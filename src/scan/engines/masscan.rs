use crate::error::ScannerError;
use crate::heartbeat::LiveScanProgress;
use crate::journal::ScanJournal;
use crate::scan::{PortObservation, ScanObservation};
use crate::types::{MasscanConfig, MasscanOutputMode, TargetParams};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::RwLock;
use tokio::time::{Duration, sleep, timeout};

const MAX_SCANNER_STDERR_BYTES: usize = 4096;
const MAX_SCANNER_LINE_BYTES: usize = 4096;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
const GRACEFUL_PAUSE_TIMEOUT: Duration = Duration::from_secs(8);
const CHECKPOINT_FLUSH_BATCH: usize = 500;
const CHECKPOINT_FLUSH_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct MasscanTelemetry {
    pub(crate) elapsed_ms: u64,
    pub(crate) peak_pps: f64,
    pub(crate) measured_pps: f64,
    pub(crate) estimated_packets: u64,
}

#[derive(Default)]
pub(crate) struct MasscanRunOptions<'a> {
    pub(crate) stage_index: usize,
    pub(crate) work_dir: Option<&'a Path>,
    pub(crate) seed: Option<u64>,
    pub(crate) resume_index: u64,
    pub(crate) estimated_packets: u64,
    pub(crate) initial_ports: Vec<PortObservation>,
    pub(crate) initial_chunk: usize,
    pub(crate) initial_elapsed_ms: u64,
    pub(crate) preserve_resume: Option<Arc<AtomicBool>>,
    pub(crate) live_progress: Option<Arc<RwLock<Option<LiveScanProgress>>>>,
}

#[derive(Debug)]
pub(crate) enum EngineOutcome {
    Completed(Vec<PortObservation>),
    Cancelled,
}

#[derive(Debug)]
pub(crate) enum ResumableEngineOutcome {
    Completed(Vec<PortObservation>, MasscanTelemetry),
    Cancelled,
}

#[derive(Default)]
struct LiveStatus {
    measured_pps: f64,
    peak_pps: f64,
    done_pct: f32,
}

#[derive(Default)]
struct StderrCapture {
    data: Vec<u8>,
    bytes: usize,
    truncated: bool,
}

impl StderrCapture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }
}

/// Validate that the configured scanner resolves to an executable file.
///
/// Explicit paths are checked directly. A bare command name is resolved
/// through `PATH`, matching the way `std::process::Command` locates programs.
pub(crate) fn validate_scanner_binary(scanner_path: &str) -> Result<(), ScannerError> {
    if scanner_path.trim().is_empty() {
        return Err(ScannerError::Config(
            "scanner.scanner_path must not be empty".into(),
        ));
    }

    let configured_path = Path::new(scanner_path);
    let resolved = if is_explicit_path(configured_path) {
        configured_path.to_path_buf()
    } else {
        find_in_path(configured_path).ok_or_else(|| {
            ScannerError::Config(format!(
                "scanner.scanner_path '{scanner_path}' was not found as an executable file in PATH"
            ))
        })?
    };

    let metadata = std::fs::metadata(&resolved).map_err(|error| {
        ScannerError::Config(format!(
            "scanner.scanner_path '{}' cannot be accessed: {error}",
            resolved.display()
        ))
    })?;

    if !metadata.is_file() {
        return Err(ScannerError::Config(format!(
            "scanner.scanner_path '{}' is not a file",
            resolved.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(ScannerError::Config(format!(
                "scanner.scanner_path '{}' is not executable",
                resolved.display()
            )));
        }
    }

    tracing::info!(scanner_path = %resolved.display(), "scanner binary validated");
    Ok(())
}

fn is_explicit_path(path: &Path) -> bool {
    path.is_absolute() || path.components().count() > 1
}

fn find_in_path(program: &Path) -> Option<PathBuf> {
    let search_path = std::env::var_os("PATH")?;
    std::env::split_paths(&search_path)
        .map(|directory| directory.join(program))
        .find(|candidate| candidate.is_file() && is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

pub(crate) async fn run(
    path: &str,
    config: &MasscanConfig,
    target: &TargetParams,
    cancel_requested: &AtomicBool,
) -> Result<EngineOutcome, ScannerError> {
    match run_with_options(
        path,
        config,
        target,
        MasscanRunOptions::default(),
        None,
        cancel_requested,
    )
    .await?
    {
        ResumableEngineOutcome::Completed(ports, _) => Ok(EngineOutcome::Completed(ports)),
        ResumableEngineOutcome::Cancelled => Ok(EngineOutcome::Cancelled),
    }
}

pub(crate) async fn run_with_options<'j>(
    path: &str,
    config: &MasscanConfig,
    target: &TargetParams,
    options: MasscanRunOptions<'_>,
    journal: Option<&mut ScanJournal<'j>>,
    cancel_requested: &AtomicBool,
) -> Result<ResumableEngineOutcome, ScannerError> {
    let live_progress_cleanup = options.live_progress.clone();
    let result =
        run_with_options_inner(path, config, target, options, journal, cancel_requested).await;
    if let Some(slot) = live_progress_cleanup {
        *slot.write().await = None;
    }
    result
}

async fn run_with_options_inner<'j>(
    path: &str,
    config: &MasscanConfig,
    target: &TargetParams,
    options: MasscanRunOptions<'_>,
    mut journal: Option<&mut ScanJournal<'j>>,
    cancel_requested: &AtomicBool,
) -> Result<ResumableEngineOutcome, ScannerError> {
    if cancel_requested.load(Ordering::Acquire) {
        return Ok(ResumableEngineOutcome::Cancelled);
    }
    let estimated_packets = if options.estimated_packets > 0 {
        options.estimated_packets
    } else {
        estimate_target_packets(&target.ip, &target.port)
    };
    let resume_enabled =
        config.output_mode == MasscanOutputMode::StandardList && options.seed.is_some();
    if let Some(work_dir) = options.work_dir {
        std::fs::create_dir_all(work_dir).map_err(|e| {
            ScannerError::Scan(format!(
                "failed to create masscan work directory '{}': {e}",
                work_dir.display()
            ))
        })?;
        // Remove stale paused.conf before starting a new pass so we only read a freshly written one.
        let stale_paused = work_dir.join("paused.conf");
        if stale_paused.exists() {
            let _ = std::fs::remove_file(&stale_paused);
        }
    }
    tracing::debug!(
        scanner_path = path,
        targets = %target.ip,
        ports = %target.port,
        rate = target.rate,
        output_mode = ?config.output_mode,
        wait_seconds = config.wait_seconds,
        max_runtime_seconds = config.max_runtime_seconds,
        seed = ?options.seed,
        resume_index = options.resume_index,
        estimated_packets,
        banner_scan = false,
        "spawning masscan process"
    );
    let started_at = Instant::now();
    let mut command = scanner_command_with_resume(
        path,
        config,
        target,
        options.work_dir,
        if resume_enabled { options.seed } else { None },
        if resume_enabled {
            options.resume_index
        } else {
            0
        },
    );
    let mut child = tokio::select! {
        biased;
        _ = wait_for_cancellation(cancel_requested) => return Ok(ResumableEngineOutcome::Cancelled),
        child = crate::process::spawn(&mut command) => {
            child.map_err(|e| ScannerError::Scan(format!("failed to spawn scanner: {e}")))?
        },
    };
    let process_id = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ScannerError::Scan("scanner stdout unavailable".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| ScannerError::Scan("scanner stderr unavailable".into()))?;
    let mut reader = BufReader::new(stdout);
    let mut observations = CollectedPorts::from_initial(options.initial_ports);
    let mut stderr_output = StderrCapture::default();
    let live_status = Arc::new(Mutex::new(LiveStatus::default()));
    let mut next_chunk = options.initial_chunk.max(1);
    let mut flushed_len = observations.results.len();

    // All three operations are polled together. The readers stay in this scope so
    // an early failure can still kill/reap the child and collect remaining stderr.
    let outcome = {
        let stderr_status = live_status.clone();
        let stderr_progress = options.live_progress.clone();
        let stdout_status = live_status.clone();
        let execution = async {
            let (_, _, status) = tokio::try_join!(
                collect_stdout_resumable(
                    &mut reader,
                    config.output_mode,
                    &mut observations,
                    StdoutFlushContext {
                        journal: journal.as_deref_mut(),
                        stage_index: options.stage_index,
                        seed: options.seed.filter(|_| resume_enabled),
                        base_resume_index: options.resume_index,
                        estimated_packets,
                        started_at,
                        initial_elapsed_ms: options.initial_elapsed_ms,
                        live_status: stdout_status,
                        next_chunk: &mut next_chunk,
                        flushed_len: &mut flushed_len,
                    },
                ),
                collect_stderr_with_status(
                    &mut stderr,
                    &mut stderr_output,
                    stderr_status,
                    stderr_progress,
                    estimated_packets,
                    options.resume_index,
                ),
                async {
                    child.wait().await.map_err(|error| ProcessFailure {
                        stage: "process_exit",
                        code: "masscan_wait_failed",
                        detail: format!("failed to wait for masscan: {error}"),
                    })
                }
            )?;
            Ok::<_, ProcessFailure>(status)
        };
        tokio::pin!(execution);
        tokio::select! {
            biased;
            _ = wait_for_cancellation(cancel_requested) => ProcessOutcome::Cancelled,
            _ = sleep(Duration::from_secs(config.max_runtime_seconds).saturating_sub(started_at.elapsed())) => {
                ProcessOutcome::Failed(ProcessFailure {
                    stage: "runtime_limit",
                    code: "masscan_runtime_limit_exceeded",
                    detail: format!("masscan exceeded the {} second runtime limit", config.max_runtime_seconds),
                })
            }
            result = &mut execution => match result {
                Ok(status) => ProcessOutcome::Exited(status),
                Err(error) => ProcessOutcome::Failed(error),
            },
        }
    };

    let should_preserve_resume = matches!(outcome, ProcessOutcome::Cancelled)
        && resume_enabled
        && options
            .preserve_resume
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));

    let outcome = if matches!(outcome, ProcessOutcome::Exited(_)) {
        outcome
    } else if should_preserve_resume {
        // Drain stdout and stderr concurrently with SIGINT graceful pause so masscan
        // cannot block on a full stdout pipe and final discovered ports are preserved.
        let pause_drain_timeout = GRACEFUL_PAUSE_TIMEOUT + CLEANUP_TIMEOUT;
        let stdout_status = live_status.clone();
        let (cleanup, stdout_drain, stderr_drain) = tokio::join!(
            graceful_pause_child(&mut child),
            timeout(
                pause_drain_timeout,
                collect_stdout_resumable(
                    &mut reader,
                    config.output_mode,
                    &mut observations,
                    StdoutFlushContext {
                        journal: None,
                        stage_index: options.stage_index,
                        seed: None,
                        base_resume_index: options.resume_index,
                        estimated_packets,
                        started_at,
                        initial_elapsed_ms: options.initial_elapsed_ms,
                        live_status: stdout_status,
                        next_chunk: &mut next_chunk,
                        flushed_len: &mut flushed_len,
                    },
                ),
            ),
            timeout(
                pause_drain_timeout,
                collect_stderr_with_status(
                    &mut stderr,
                    &mut stderr_output,
                    live_status.clone(),
                    None,
                    estimated_packets,
                    options.resume_index,
                ),
            ),
        );
        if !matches!(stdout_drain, Ok(Ok(()))) {
            tracing::warn!(
                event = "MasscanStdoutDrainIncomplete",
                "masscan stdout drain during graceful pause did not finish cleanly"
            );
        }
        if !matches!(stderr_drain, Ok(Ok(()))) {
            stderr_output.truncated = true;
            tracing::warn!(
                event = "MasscanStderrDrainIncomplete",
                "masscan stderr cleanup did not finish"
            );
        }
        match cleanup {
            Ok(()) => outcome,
            Err(detail) => ProcessOutcome::Failed(ProcessFailure {
                stage: "cleanup",
                code: "masscan_cleanup_failed",
                detail,
            }),
        }
    } else {
        let cleanup = stop_child(&mut child).await;
        // A descendant retaining stderr must not block cancellation indefinitely.
        let drain = timeout(
            CLEANUP_TIMEOUT,
            collect_stderr_with_status(
                &mut stderr,
                &mut stderr_output,
                live_status.clone(),
                None,
                estimated_packets,
                options.resume_index,
            ),
        )
        .await;
        if !matches!(drain, Ok(Ok(()))) {
            stderr_output.truncated = true;
            tracing::warn!(
                event = "MasscanStderrDrainIncomplete",
                "masscan stderr cleanup did not finish"
            );
        }
        match cleanup {
            Ok(()) => outcome,
            Err(detail) => ProcessOutcome::Failed(ProcessFailure {
                stage: "cleanup",
                code: "masscan_cleanup_failed",
                detail,
            }),
        }
    };

    let (status, failure) = match outcome {
        ProcessOutcome::Cancelled => {
            if should_preserve_resume {
                let paused_values = options.work_dir.and_then(|dir| {
                    std::fs::read_to_string(dir.join("paused.conf"))
                        .ok()
                        .and_then(|content| parse_paused_conf(&content))
                });
                let live = live_status
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .done_pct;
                let (saved_seed, saved_resume_index) = match paused_values {
                    Some((seed, idx)) => (seed, idx.max(options.resume_index)),
                    None => (
                        options.seed.unwrap_or(0),
                        safe_resume_index(estimated_packets, live, options.resume_index),
                    ),
                };
                if let Some(j) = journal
                    && saved_seed != 0
                {
                    let delta: Vec<ScanObservation> = observations.results[flushed_len..]
                        .iter()
                        .cloned()
                        .map(ScanObservation::Port)
                        .collect();
                    let elapsed_ms = options
                        .initial_elapsed_ms
                        .saturating_add(started_at.elapsed().as_millis() as u64);
                    if let Err(error) = j.save_masscan_progress(
                        options.stage_index,
                        next_chunk,
                        elapsed_ms,
                        saved_seed,
                        saved_resume_index,
                        (!delta.is_empty()).then_some(delta.as_slice()),
                    ) {
                        tracing::warn!(%error, "failed to persist masscan resume checkpoint");
                    } else {
                        tracing::info!(
                            event = "MasscanResumeSaved",
                            seed = saved_seed,
                            resume_index = saved_resume_index,
                            from_paused_conf = paused_values.is_some(),
                            saved_ports = delta.len(),
                            "saved masscan native resume checkpoint"
                        );
                    }
                }
            } else if let Some(work_dir) = options.work_dir {
                let _ = std::fs::remove_dir_all(work_dir);
            }
            tracing::info!(
                event = "PortDiscoveryCancelled",
                result_count = observations.results.len(),
                preserved_resume = should_preserve_resume,
                "masscan cancelled"
            );
            return Ok(ResumableEngineOutcome::Cancelled);
        }
        ProcessOutcome::Failed(error) => (None, Some(error)),
        ProcessOutcome::Exited(status) if !status.success() => (
            Some(status),
            Some(ProcessFailure {
                stage: "process_exit",
                code: "masscan_nonzero_exit",
                detail: format!("masscan exited with {status}"),
            }),
        ),
        ProcessOutcome::Exited(status) => (Some(status), None),
    };
    let elapsed_ms = started_at.elapsed().as_millis() as u64;
    let total_elapsed_ms = options.initial_elapsed_ms.saturating_add(elapsed_ms);
    let (live_pps, peak_pps) = {
        let guard = live_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.measured_pps, guard.peak_pps)
    };
    let effective_pps = if total_elapsed_ms > 0 && estimated_packets > 0 {
        estimated_packets as f64 / (total_elapsed_ms as f64 / 1000.0)
    } else {
        live_pps
    };
    tracing::info!(
        event = "PortDiscoveryCompleted",
        exit_code = ?status.and_then(|s| s.code()),
        success = failure.is_none(),
        elapsed_ms,
        total_elapsed_ms,
        output_mode = ?config.output_mode,
        discovered_count = observations.discovered_count,
        unknown_count = observations.unknown_count,
        invalid_line_count = observations.invalid_count,
        filtered_count = observations.filtered_count,
        duplicate_count = observations.duplicate_count,
        result_count = observations.results.len(),
        measured_pps = effective_pps,
        peak_pps,
        "port discovery finished"
    );
    if let Some(error) = failure {
        if let Some(work_dir) = options.work_dir {
            let _ = std::fs::remove_dir_all(work_dir);
        }
        let stderr_text = stderr_output.text();
        let detail = if stderr_text.trim().is_empty() {
            error.detail
        } else {
            format!("{}; stderr: {}", error.detail, stderr_text.trim())
        };
        return Err(ScannerError::external_process(
            "masscan",
            error.stage,
            error.code,
            detail,
            process_id,
            status.and_then(|s| s.code()),
            elapsed_ms,
            observations.results.len(),
            observations.invalid_count,
            stderr_output.bytes,
            stderr_output.truncated,
        ));
    }
    if let Some(work_dir) = options.work_dir {
        let _ = std::fs::remove_dir_all(work_dir);
    }
    // A lease can be revoked just as the process/readers finish.
    if cancel_requested.load(Ordering::Acquire) {
        return Ok(ResumableEngineOutcome::Cancelled);
    }
    Ok(ResumableEngineOutcome::Completed(
        observations.results,
        MasscanTelemetry {
            elapsed_ms: total_elapsed_ms,
            peak_pps,
            measured_pps: effective_pps,
            estimated_packets,
        },
    ))
}

fn resolve_scanner_program(path: &str, work_dir: Option<&Path>) -> PathBuf {
    let candidate = Path::new(path);
    if work_dir.is_some()
        && is_explicit_path(candidate)
        && candidate.is_relative()
        && let Ok(cwd) = std::env::current_dir()
    {
        return cwd.join(candidate);
    }
    candidate.to_path_buf()
}

fn scanner_command_with_resume(
    path: &str,
    config: &MasscanConfig,
    target: &TargetParams,
    work_dir: Option<&Path>,
    seed: Option<u64>,
    resume_index: u64,
) -> Command {
    let program = resolve_scanner_program(path, work_dir);
    let mut command = Command::new(program);
    command
        .arg(&target.ip)
        .args(["-p", &target.port])
        .args(["--rate", &target.rate.to_string()])
        .args(["--output-format", "list"])
        .args(["--output-filename", "-"]);
    if config.output_mode == MasscanOutputMode::StandardList {
        command
            .args(["--nointeractive", "--open-only"])
            .args(["--wait", &config.wait_seconds.to_string()]);
        if let Some(seed) = seed {
            command.args(["--seed", &seed.to_string()]);
            if resume_index > 0 {
                command.args(["--resume-index", &resume_index.to_string()]);
            }
        }
    }
    if let Some(dir) = work_dir {
        command.current_dir(dir);
    }
    // Compatible mode intentionally retains the old fork's argument contract.
    command
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    command
}

struct ProcessFailure {
    stage: &'static str,
    code: &'static str,
    detail: String,
}

enum ProcessOutcome {
    Exited(std::process::ExitStatus),
    Failed(ProcessFailure),
    Cancelled,
}

async fn wait_for_cancellation(cancel_requested: &AtomicBool) {
    while !cancel_requested.load(Ordering::Acquire) {
        sleep(Duration::from_millis(100)).await;
    }
}

async fn stop_child(child: &mut Child) -> Result<(), String> {
    child
        .start_kill()
        .map_err(|e| format!("failed to stop masscan: {e}"))?;
    timeout(CLEANUP_TIMEOUT, child.wait())
        .await
        .map_err(|_| "timed out reaping masscan".to_owned())?
        .map_err(|e| format!("failed to reap masscan: {e}"))?;
    Ok(())
}

async fn graceful_pause_child(child: &mut Child) -> Result<(), String> {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            // Send SIGINT so official masscan writes `paused.conf` with exact seed and resume-index.
            let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
            if rc == 0 {
                match timeout(GRACEFUL_PAUSE_TIMEOUT, child.wait()).await {
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(e)) => {
                        return Err(format!("failed waiting for masscan SIGINT exit: {e}"));
                    }
                    Err(_) => {
                        tracing::warn!(
                            pid,
                            "masscan did not exit after SIGINT within grace timeout; escalating to SIGKILL"
                        );
                    }
                }
            }
        }
    }
    stop_child(child).await
}

#[derive(Default)]
struct CollectedPorts {
    results: Vec<PortObservation>,
    // The boolean records whether the retained timestamp came from list output.
    endpoints: HashMap<(String, String, u16), (usize, bool)>,
    discovered_count: usize,
    duplicate_count: usize,
    invalid_count: usize,
    filtered_count: usize,
    unknown_count: usize,
}

impl CollectedPorts {
    fn from_initial(initial: Vec<PortObservation>) -> Self {
        let mut collected = Self::default();
        for observation in initial {
            collected.insert(observation, true);
        }
        collected.discovered_count = 0;
        collected.duplicate_count = 0;
        collected
    }

    fn insert(&mut self, observation: PortObservation, has_timestamp: bool) {
        self.discovered_count += 1;
        let key = (
            observation.ip.clone(),
            observation.protocol.clone(),
            observation.port,
        );
        if let Some(&(index, previous_has_timestamp)) = self.endpoints.get(&key) {
            self.duplicate_count += 1;
            if has_timestamp && !previous_has_timestamp {
                self.results[index] = observation;
                self.endpoints.insert(key, (index, true));
            }
        } else {
            self.endpoints
                .insert(key, (self.results.len(), has_timestamp));
            self.results.push(observation);
        }
    }
}

struct StdoutFlushContext<'a, 'j> {
    journal: Option<&'a mut ScanJournal<'j>>,
    stage_index: usize,
    seed: Option<u64>,
    base_resume_index: u64,
    estimated_packets: u64,
    started_at: Instant,
    initial_elapsed_ms: u64,
    live_status: Arc<Mutex<LiveStatus>>,
    next_chunk: &'a mut usize,
    flushed_len: &'a mut usize,
}

async fn collect_stdout_resumable<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    mode: MasscanOutputMode,
    observations: &mut CollectedPorts,
    mut flush: StdoutFlushContext<'_, '_>,
) -> Result<(), ProcessFailure> {
    let mut buffer = Vec::new();
    let mut last_flush = Instant::now();
    loop {
        let line = read_bounded_line(reader, &mut buffer)
            .await
            .map_err(|error| {
                observations.invalid_count += 1;
                ProcessFailure {
                    stage: "read_stdout",
                    code: "masscan_stdout_read_failed",
                    detail: format!("failed to read masscan output: {error}"),
                }
            })?;
        let Some(line) = line else { return Ok(()) };
        match MasscanLine::parse(&line, mode) {
            Ok(MasscanLine::Discovered(record, has_timestamp)) => {
                observations.insert(record, has_timestamp);
                let pending = observations
                    .results
                    .len()
                    .saturating_sub(*flush.flushed_len);
                if let (Some(seed), Some(journal)) = (flush.seed, flush.journal.as_deref_mut())
                    && (pending >= CHECKPOINT_FLUSH_BATCH
                        || (pending > 0 && last_flush.elapsed() >= CHECKPOINT_FLUSH_INTERVAL))
                {
                    let done_pct = flush
                        .live_status
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .done_pct;
                    let safe_idx = safe_resume_index(
                        flush.estimated_packets,
                        done_pct,
                        flush.base_resume_index,
                    );
                    let delta: Vec<ScanObservation> = observations.results[*flush.flushed_len..]
                        .iter()
                        .cloned()
                        .map(ScanObservation::Port)
                        .collect();
                    let elapsed_ms = flush
                        .initial_elapsed_ms
                        .saturating_add(flush.started_at.elapsed().as_millis() as u64);
                    if let Err(error) = journal.save_masscan_progress(
                        flush.stage_index,
                        *flush.next_chunk,
                        elapsed_ms,
                        seed,
                        safe_idx,
                        Some(&delta),
                    ) {
                        tracing::warn!(%error, "failed incremental masscan checkpoint flush");
                    } else {
                        *flush.flushed_len = observations.results.len();
                        *flush.next_chunk = flush.next_chunk.saturating_add(1);
                        last_flush = Instant::now();
                    }
                }
            }
            Ok(MasscanLine::Ignored) => {}
            Ok(MasscanLine::Filtered) => observations.filtered_count += 1,
            Ok(MasscanLine::CompletionMarker) => {
                tracing::debug!(
                    "legacy completion marker received; waiting for EOF and process exit"
                );
            }
            Ok(MasscanLine::Unknown) => {
                observations.unknown_count += 1;
                if observations.unknown_count == 1 {
                    tracing::warn!(event = "MasscanOutputLineIgnored", output_mode = ?mode, "unrecognized compatibility output line ignored");
                }
            }
            Err(detail) => {
                observations.invalid_count += 1;
                return Err(ProcessFailure {
                    stage: "parse_output",
                    code: "masscan_invalid_output",
                    detail,
                });
            }
        }
    }
}

// Keep allocations bounded even if a subprocess never emits a newline.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            if buffer.is_empty() {
                return Ok(None);
            }
            break;
        }
        let end = bytes.iter().position(|&b| b == b'\n').map(|p| p + 1);
        let count = end.unwrap_or(bytes.len());
        if buffer.len().saturating_add(count) > MAX_SCANNER_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "masscan output line exceeds 4096 bytes",
            ));
        }
        buffer.extend_from_slice(&bytes[..count]);
        reader.consume(count);
        if end.is_some() {
            break;
        }
    }
    String::from_utf8(std::mem::take(buffer))
        .map(Some)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

async fn collect_stderr_with_status(
    stderr: &mut ChildStderr,
    capture: &mut StderrCapture,
    live_status: Arc<Mutex<LiveStatus>>,
    live_progress: Option<Arc<RwLock<Option<LiveScanProgress>>>>,
    estimated_packets: u64,
    base_resume_index: u64,
) -> Result<(), ProcessFailure> {
    let mut chunk = [0u8; 8192];
    let mut line_buf = Vec::new();
    let mut last_publish: Option<Instant> = None;
    loop {
        let count = stderr
            .read(&mut chunk)
            .await
            .map_err(|error| ProcessFailure {
                stage: "read_stderr",
                code: "masscan_stderr_read_failed",
                detail: format!("failed to read masscan stderr: {error}"),
            })?;
        if count == 0 {
            if !line_buf.is_empty() {
                process_stderr_line(
                    &line_buf,
                    capture,
                    &live_status,
                    live_progress.as_ref(),
                    estimated_packets,
                    base_resume_index,
                    &mut last_publish,
                    true,
                )
                .await;
            }
            return Ok(());
        }
        capture.bytes = capture.bytes.saturating_add(count);
        for &b in &chunk[..count] {
            if b == b'\n' || b == b'\r' {
                if !line_buf.is_empty() {
                    process_stderr_line(
                        &line_buf,
                        capture,
                        &live_status,
                        live_progress.as_ref(),
                        estimated_packets,
                        base_resume_index,
                        &mut last_publish,
                        false,
                    )
                    .await;
                    line_buf.clear();
                }
            } else if line_buf.len() < MAX_SCANNER_LINE_BYTES {
                line_buf.push(b);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_stderr_line(
    raw: &[u8],
    capture: &mut StderrCapture,
    live_status: &Arc<Mutex<LiveStatus>>,
    live_progress: Option<&Arc<RwLock<Option<LiveScanProgress>>>>,
    estimated_packets: u64,
    base_resume_index: u64,
    last_publish: &mut Option<Instant>,
    force_publish: bool,
) {
    let text = String::from_utf8_lossy(raw);
    if let Some((pps, done_pct)) = parse_masscan_status_line(&text) {
        let waiting = text.contains("waiting ");
        let (reported_pps, peak_pps, safe_idx) = {
            let mut guard = live_status
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !waiting || pps > 0.0 {
                guard.measured_pps = pps;
            }
            if pps > guard.peak_pps {
                guard.peak_pps = pps;
            }
            if done_pct > guard.done_pct {
                guard.done_pct = done_pct;
            }
            (
                guard.measured_pps,
                guard.peak_pps,
                safe_resume_index(estimated_packets, guard.done_pct, base_resume_index),
            )
        };
        let due = last_publish.is_none_or(|prev| prev.elapsed() >= Duration::from_secs(1));
        if let Some(progress_slot) = live_progress
            && (force_publish || due)
        {
            *progress_slot.write().await = Some(LiveScanProgress {
                stage: if waiting {
                    "port_discovery_wait"
                } else {
                    "port_discovery"
                },
                measured_pps: reported_pps,
                peak_pps,
                done_pct,
                resume_index: safe_idx,
                estimated_packets,
            });
            *last_publish = Some(Instant::now());
        }
        return;
    }
    let remaining = MAX_SCANNER_STDERR_BYTES.saturating_sub(capture.data.len());
    if remaining > 0 {
        let copy_len = raw.len().min(remaining);
        capture.data.extend_from_slice(&raw[..copy_len]);
        if copy_len < remaining {
            capture.data.push(b'\n');
        }
    }
    capture.truncated |= raw.len() > remaining;
}

/// Parse official masscan status line on stderr:
/// e.g. `rate: 171.23-kpps, 42.10% done, 0:02:14 remaining, found=1234`
pub(crate) fn parse_masscan_status_line(line: &str) -> Option<(f64, f32)> {
    let rate_idx = line.find("rate:")?;
    let after_rate = line[rate_idx + 5..].trim_start();
    let rate_token = after_rate.split([',', ' ', '\t']).next()?;
    let (num_str, multiplier) = if let Some(v) = rate_token.strip_suffix("-Mpps") {
        (v, 1_000_000.0)
    } else if let Some(v) = rate_token.strip_suffix("Mpps") {
        (v, 1_000_000.0)
    } else if let Some(v) = rate_token.strip_suffix("-kpps") {
        (v, 1_000.0)
    } else if let Some(v) = rate_token.strip_suffix("kpps") {
        (v, 1_000.0)
    } else if let Some(v) = rate_token.strip_suffix("-pps") {
        (v, 1.0)
    } else {
        (rate_token.strip_suffix("pps")?, 1.0)
    };
    let pps = num_str.trim().parse::<f64>().ok()? * multiplier;
    if !pps.is_finite() || pps < 0.0 {
        return None;
    }
    let done_idx = line.find("% done")?;
    let before_done = line[..done_idx].trim_end();
    let pct_token = before_done.rsplit([',', ' ', '\t']).next()?;
    let done_pct = pct_token.parse::<f32>().ok()?.clamp(0.0, 100.0);
    Some((pps, done_pct))
}

/// Parse `seed = ...` and `resume-index = ...` from masscan's native `paused.conf`.
pub(crate) fn parse_paused_conf(content: &str) -> Option<(u64, u64)> {
    let mut seed: Option<u64> = None;
    let mut resume_index: Option<u64> = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "seed" => seed = value.trim().parse::<u64>().ok(),
            "resume-index" => resume_index = value.trim().parse::<u64>().ok(),
            _ => {}
        }
    }
    Some((seed?, resume_index?))
}

/// Conservative crash-recovery resume index derived from progress percentage with a 0.5% safety backstep.
pub(crate) fn safe_resume_index(
    estimated_packets: u64,
    done_pct: f32,
    prev_resume_index: u64,
) -> u64 {
    if estimated_packets == 0 || !done_pct.is_finite() || done_pct <= 0.5 {
        return prev_resume_index;
    }
    let safe_ratio = ((f64::from(done_pct) - 0.5) / 100.0).clamp(0.0, 0.995);
    let candidate = (estimated_packets as f64 * safe_ratio).floor() as u64;
    candidate.max(prev_resume_index).min(estimated_packets)
}

/// Estimate total IP*port packet probes for a masscan target expression.
pub(crate) fn estimate_target_packets(ip_expr: &str, port_expr: &str) -> u64 {
    let port_count = count_ports(port_expr);
    if port_count == 0 {
        return 0;
    }
    let mut total_ips: u128 = 0;
    for raw in ip_expr.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let addrs: u128 = if let Ok(net) = raw.parse::<ipnet::IpNet>() {
            let host_bits = match net {
                ipnet::IpNet::V4(v4) => u32::from(32 - v4.prefix_len()),
                ipnet::IpNet::V6(v6) => u32::from(128 - v6.prefix_len()),
            };
            if host_bits >= 64 {
                u128::from(u64::MAX)
            } else {
                1u128 << host_bits
            }
        } else if raw.parse::<IpAddr>().is_ok() {
            1
        } else {
            0
        };
        total_ips = total_ips.saturating_add(addrs);
    }
    let packets = total_ips.saturating_mul(u128::from(port_count));
    u64::try_from(packets).unwrap_or(u64::MAX)
}

fn count_ports(port_expr: &str) -> u64 {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for segment in port_expr.split(',') {
        let segment = segment.trim();
        let (start, end) = match segment.split_once('-') {
            Some((a, b)) => match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                (Ok(a), Ok(b)) if a > 0 && a <= b => (a, b),
                _ => continue,
            },
            None => match segment.parse::<u16>() {
                Ok(p) if p > 0 => (p, p),
                _ => continue,
            },
        };
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    let mut count = 0u64;
    let mut current_end = 0u32;
    for (start, end) in ranges {
        let s = u32::from(start).max(current_end + 1);
        let e = u32::from(end);
        if s <= e {
            count += u64::from(e - s + 1);
            current_end = e;
        }
    }
    count
}

// ---- Masscan line parser ------------------------------------------------

#[derive(Debug)]
enum MasscanLine {
    Discovered(PortObservation, bool),
    Ignored,
    Filtered,
    CompletionMarker,
    Unknown,
}

impl MasscanLine {
    fn parse(line: &str, mode: MasscanOutputMode) -> Result<Self, String> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(Self::Ignored);
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields[0] {
            "open" | "closed" | "up" | "unknown" => parse_list(&fields),
            "Discovered" if mode == MasscanOutputMode::Compatible => parse_discovered(&fields),
            "COMPLETE" | "DONE_OK" if mode == MasscanOutputMode::Compatible => {
                Ok(Self::CompletionMarker)
            }
            marker if marker.starts_with("ERROR") => Err(format!("masscan error marker: {line}")),
            _ if mode == MasscanOutputMode::StandardList || line.starts_with(['[', '{', '<']) => {
                Err("unexpected masscan output; expected standard list format".into())
            }
            _ => Ok(Self::Unknown),
        }
    }
}

fn parse_list(fields: &[&str]) -> Result<MasscanLine, String> {
    if fields.len() != 5 {
        return Err(
            "masscan list record must contain state, protocol, port, IP and timestamp".into(),
        );
    }
    let timestamp = fields[4]
        .parse::<i64>()
        .ok()
        .filter(|&value| value >= 0)
        .and_then(|value| value.checked_mul(1000))
        .ok_or_else(|| "invalid masscan Unix timestamp".to_owned())?;
    parse_endpoint(fields[0], fields[1], fields[2], fields[3], timestamp, true)
}

fn parse_discovered(fields: &[&str]) -> Result<MasscanLine, String> {
    let now = chrono::Utc::now().timestamp_millis();
    if fields.len() == 6 && fields[2] == "port" && fields[4] == "on" {
        let (port, protocol) = fields[3]
            .split_once('/')
            .ok_or_else(|| "invalid masscan console port/protocol".to_owned())?;
        if !matches!(fields[1], "open" | "closed") {
            return Err("invalid masscan console port state".into());
        }
        parse_endpoint(fields[1], protocol, port, fields[5], now, false)
    } else if fields.len() == 4 {
        parse_endpoint("open", fields[2], fields[1], fields[3], now, false)
    } else {
        Err("invalid masscan Discovered record".into())
    }
}

fn parse_endpoint(
    state: &str,
    protocol: &str,
    port: &str,
    ip: &str,
    observed_at: i64,
    has_timestamp: bool,
) -> Result<MasscanLine, String> {
    let ip = ip
        .parse::<IpAddr>()
        .map_err(|_| "invalid masscan IP address".to_owned())?;
    let port = port
        .parse::<u16>()
        .map_err(|_| "invalid masscan port".to_owned())?;
    if !matches!(protocol, "tcp" | "udp" | "sctp" | "icmp" | "arp") {
        return Err("invalid masscan protocol".into());
    }
    if state != "open" || !matches!(protocol, "tcp" | "udp") {
        return Ok(MasscanLine::Filtered);
    }
    Ok(MasscanLine::Discovered(
        PortObservation {
            ip: ip.to_string(),
            port,
            protocol: protocol.into(),
            state: "open".into(),
            source: "masscan".into(),
            observed_at,
        },
        has_timestamp,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn nonzero_scanner_exit_returns_error_with_stderr() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "scanner-rs-failing-scanner-{}-{nonce}",
            std::process::id()
        ));
        std::fs::write(
            &path,
            b"#!/bin/sh\nprintf 'args:%s\\n' \"$*\" >&2\nprintf 'permission denied by test scanner\\n' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let target = TargetParams {
            ip: "192.0.2.1/32".into(),
            port: "80".into(),
            rate: 100,
            address_family: "ipv4".into(),
        };
        let cancel_requested = AtomicBool::new(false);
        let result = run(
            path.to_str().unwrap(),
            &MasscanConfig::default(),
            &target,
            &cancel_requested,
        )
        .await;
        std::fs::remove_file(&path).unwrap();

        let error = match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("non-zero scanner exit must not be reported as completed"),
        };
        assert!(error.contains("exit status: 1"), "{error}");
        assert!(
            error.contains("permission denied by test scanner"),
            "{error}"
        );
        assert!(!error.contains("--source-port"));
    }

    #[test]
    fn validate_scanner_binary_accepts_current_executable() {
        let executable = std::env::current_exe().expect("current executable path");

        assert!(validate_scanner_binary(executable.to_str().unwrap()).is_ok());
    }

    #[test]
    fn validate_scanner_binary_rejects_missing_file() {
        let path = std::env::temp_dir().join(format!(
            "scanner-rs-missing-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));

        let error = validate_scanner_binary(path.to_str().unwrap()).unwrap_err();

        assert!(error.to_string().contains("cannot be accessed"));
        assert!(error.to_string().contains(path.to_str().unwrap()));
    }

    #[test]
    fn validate_scanner_binary_rejects_directory() {
        let directory = std::env::temp_dir();

        let error = validate_scanner_binary(directory.to_str().unwrap()).unwrap_err();

        assert!(error.to_string().contains("is not a file"));
    }

    #[cfg(unix)]
    #[test]
    fn validate_scanner_binary_rejects_file_without_execute_permission() {
        use std::os::unix::fs::PermissionsExt;

        let path =
            std::env::temp_dir().join(format!("scanner-rs-not-executable-{}", std::process::id()));
        std::fs::write(&path, b"not executable").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let error = validate_scanner_binary(path.to_str().unwrap()).unwrap_err();
        std::fs::remove_file(&path).unwrap();

        assert!(error.to_string().contains("is not executable"));
    }

    fn record(line: &str, mode: MasscanOutputMode) -> (PortObservation, bool) {
        match MasscanLine::parse(line, mode).unwrap() {
            MasscanLine::Discovered(record, has_timestamp) => (record, has_timestamp),
            other => panic!("expected port observation, got {other:?}"),
        }
    }

    #[test]
    fn list_records_preserve_unix_time_and_normalize_ipv6() {
        let (r, has_timestamp) = record(
            "\topen  tcp  443  2001:0DB8:0:0::10  1720000000\r\n",
            MasscanOutputMode::StandardList,
        );
        assert_eq!(r.ip, "2001:db8::10");
        assert_eq!(r.port, 443);
        assert_eq!(r.protocol, "tcp");
        assert_eq!(r.observed_at, 1_720_000_000_000);
        assert_eq!(r.source, "masscan");
        assert!(has_timestamp);
        let (udp, _) = record("open udp 53 192.0.2.1 1", MasscanOutputMode::StandardList);
        assert_eq!(udp.protocol, "udp");
    }

    #[test]
    fn compatible_supports_both_console_and_modified_discovered_records() {
        for line in [
            "Discovered  80 tcp 192.0.2.1",
            "Discovered open port 80/tcp on 192.0.2.1",
        ] {
            let (r, has_timestamp) = record(line, MasscanOutputMode::Compatible);
            assert_eq!(
                (r.port, r.ip.as_str(), r.state.as_str()),
                (80, "192.0.2.1", "open")
            );
            assert!(!has_timestamp);
            assert!(r.observed_at > 0);
            assert!(MasscanLine::parse(line, MasscanOutputMode::StandardList).is_err());
        }
    }

    #[test]
    fn list_parser_distinguishes_comments_filtered_records_and_invalid_output() {
        for line in ["", " \r\n", "#masscan", "# end"] {
            assert!(matches!(
                MasscanLine::parse(line, MasscanOutputMode::StandardList),
                Ok(MasscanLine::Ignored)
            ));
        }
        for line in [
            "closed tcp 80 192.0.2.1 1",
            "up arp 0 192.0.2.1 1",
            "open sctp 80 192.0.2.1 1",
        ] {
            assert!(matches!(
                MasscanLine::parse(line, MasscanOutputMode::StandardList),
                Ok(MasscanLine::Filtered)
            ));
        }
        for line in [
            "open tcp 80 192.0.2.1",
            "open tcp 80 192.0.2.1 1 extra",
            "open tcp 65536 192.0.2.1 1",
            "open tcp x 192.0.2.1 1",
            "open tcp 80 hostname 1",
            "open bad 80 192.0.2.1 1",
            "open tcp 80 192.0.2.1 -1",
            "open tcp 80 192.0.2.1 invalid",
            "open tcp 80 192.0.2.1 9223372036854776",
            "Discovered open port invalid on 192.0.2.1",
            "Discovered open port 80/tcp on invalid",
            "Discovered 80 tcp",
            "[",
            "{\"ip\":\"192.0.2.1\"}",
            "<nmaprun>",
            "ERROR permission denied",
            "ERROR: permission denied",
        ] {
            assert!(
                MasscanLine::parse(line, MasscanOutputMode::Compatible).is_err(),
                "accepted {line}"
            );
            assert!(
                MasscanLine::parse(line, MasscanOutputMode::StandardList).is_err(),
                "accepted {line}"
            );
        }
        assert!(matches!(
            MasscanLine::parse("Starting masscan", MasscanOutputMode::Compatible),
            Ok(MasscanLine::Unknown)
        ));
        assert!(MasscanLine::parse("Starting masscan", MasscanOutputMode::StandardList).is_err());
    }

    #[test]
    fn only_exact_legacy_marker_tokens_are_recognized() {
        for line in ["COMPLETE", "DONE_OK details"] {
            assert!(matches!(
                MasscanLine::parse(line, MasscanOutputMode::Compatible),
                Ok(MasscanLine::CompletionMarker)
            ));
            assert!(MasscanLine::parse(line, MasscanOutputMode::StandardList).is_err());
        }
        assert!(matches!(
            MasscanLine::parse("COMPLETEgarbage", MasscanOutputMode::Compatible),
            Ok(MasscanLine::Unknown)
        ));
    }

    #[test]
    fn duplicate_endpoints_prefer_standard_timestamp_in_both_orders() {
        for lines in [
            [
                "Discovered open port 80/tcp on 192.0.2.1",
                "open tcp 80 192.0.2.1 1",
            ],
            ["open tcp 80 192.0.2.1 1", "Discovered 80 tcp 192.0.2.1"],
        ] {
            let mut collected = CollectedPorts::default();
            for line in lines {
                let (r, timestamp) = record(line, MasscanOutputMode::Compatible);
                collected.insert(r, timestamp);
            }
            assert_eq!(collected.results.len(), 1);
            assert_eq!(collected.results[0].observed_at, 1000);
            assert_eq!(collected.duplicate_count, 1);
        }
    }

    #[tokio::test]
    async fn reader_accepts_final_record_without_newline_and_rejects_invalid_utf8() {
        let mut buffer = Vec::new();
        let mut reader = BufReader::new(&b"open tcp 80 192.0.2.1 1"[..]);
        assert_eq!(
            read_bounded_line(&mut reader, &mut buffer)
                .await
                .unwrap()
                .unwrap(),
            "open tcp 80 192.0.2.1 1"
        );
        assert!(
            read_bounded_line(&mut reader, &mut buffer)
                .await
                .unwrap()
                .is_none()
        );
        let mut reader = BufReader::new(&b"\xff\n"[..]);
        assert!(read_bounded_line(&mut reader, &mut buffer).await.is_err());
    }

    #[cfg(unix)]
    struct TestScanner {
        path: PathBuf,
    }

    #[cfg(unix)]
    impl TestScanner {
        fn new(script: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let path =
                std::env::temp_dir().join(format!("masscan-contract-{}", uuid::Uuid::now_v7()));
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        async fn run(
            &self,
            config: &MasscanConfig,
            cancel: &AtomicBool,
        ) -> Result<EngineOutcome, ScannerError> {
            timeout(
                Duration::from_secs(8),
                super::run(
                    self.path.to_str().unwrap(),
                    config,
                    &TargetParams {
                        ip: "192.0.2.1/32".into(),
                        port: "80,443".into(),
                        rate: 100,
                        address_family: "ipv4".into(),
                    },
                    cancel,
                ),
            )
            .await
            .expect("scanner must not hang")
        }

        async fn wait_for_pid(&self) -> i32 {
            let deadline = Instant::now();
            loop {
                if let Ok(pid) = std::fs::read_to_string(self.path.with_extension("pid"))
                    && let Ok(pid) = pid.trim().parse()
                {
                    return pid;
                }
                assert!(
                    deadline.elapsed() < Duration::from_secs(3),
                    "test child did not start"
                );
                sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[cfg(unix)]
    impl Drop for TestScanner {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(self.path.with_extension("pid"));
        }
    }

    fn standard_config() -> MasscanConfig {
        MasscanConfig {
            output_mode: MasscanOutputMode::StandardList,
            wait_seconds: 0,
            max_runtime_seconds: 5,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn standard_command_and_headerless_eof_work_without_modified_markers() {
        let scanner = TestScanner::new(
            r#"
[ "$*" = '192.0.2.1/32 -p 80,443 --rate 100 --output-format list --output-filename - --nointeractive --open-only --wait 0' ] || exit 9
printf '#masscan\nopen tcp 80 192.0.2.1 1720000000\nopen tcp 80 192.0.2.1 1720000001\nopen tcp 443 2001:db8::1 1720000000\n# end\n'
"#,
        );
        let EngineOutcome::Completed(results) = scanner
            .run(&standard_config(), &AtomicBool::new(false))
            .await
            .unwrap()
        else {
            panic!("must complete")
        };
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].observed_at, 1_720_000_000_000);
        assert_eq!(results[1].ip, "2001:db8::1");
        let scanner = TestScanner::new("printf 'open tcp 80 192.0.2.1 1'");
        assert!(
            matches!(scanner.run(&standard_config(), &AtomicBool::new(false)).await.unwrap(), EngineOutcome::Completed(results) if results.len() == 1)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_arguments_and_trailing_records_after_markers_are_preserved() {
        let scanner = TestScanner::new(
            r#"
[ "$*" = '192.0.2.1/32 -p 80,443 --rate 100 --output-format list --output-filename -' ] || exit 9
printf 'Discovered 80 tcp 192.0.2.1\nCOMPLETE\nDONE_OK\n'
i=0
while [ "$i" -lt 3000 ]; do printf 'open tcp 443 192.0.2.1 1\n'; i=$((i + 1)); done
"#,
        );
        assert!(
            matches!(scanner.run(&MasscanConfig::default(), &AtomicBool::new(false)).await.unwrap(), EngineOutcome::Completed(results) if results.len() == 2)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn empty_and_comment_only_output_are_successful_zero_results() {
        for script in ["exit 0", "printf '#masscan\n# end\n'"] {
            let scanner = TestScanner::new(script);
            assert!(
                matches!(scanner.run(&standard_config(), &AtomicBool::new(false)).await.unwrap(), EngineOutcome::Completed(results) if results.is_empty())
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn busy_executable_is_retried_until_the_writer_closes() {
        let scanner = TestScanner::new("printf 'open tcp 80 192.0.2.1 1\\n'");
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&scanner.path)
            .unwrap();
        let config = standard_config();
        let cancel = AtomicBool::new(false);
        let (outcome, ()) = tokio::join!(scanner.run(&config, &cancel), async {
            sleep(Duration::from_millis(50)).await;
            drop(writer);
        });
        assert!(
            matches!(outcome.unwrap(), EngineOutcome::Completed(results) if results.len() == 1)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn persistently_busy_executable_returns_a_bounded_spawn_error() {
        let scanner = TestScanner::new("exit 0");
        let _writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&scanner.path)
            .unwrap();
        let outcome = timeout(
            Duration::from_secs(2),
            scanner.run(&standard_config(), &AtomicBool::new(false)),
        )
        .await
        .expect("busy executable retries must be bounded");
        assert!(
            matches!(outcome, Err(ScannerError::Scan(error)) if error.contains("Text file busy"))
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancellation_interrupts_busy_executable_retries() {
        let scanner = TestScanner::new("exit 0");
        let _writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&scanner.path)
            .unwrap();
        let config = standard_config();
        let cancel = AtomicBool::new(false);
        let (outcome, ()) = tokio::join!(scanner.run(&config, &cancel), async {
            sleep(Duration::from_millis(50)).await;
            cancel.store(true, Ordering::Relaxed);
        });
        assert!(matches!(outcome.unwrap(), EngineOutcome::Cancelled));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn damaged_output_is_an_error_even_after_valid_results() {
        for script in [
            "printf 'open tcp 80 192.0.2.1 1\nopen tcp broken 192.0.2.1 1\n'",
            "printf 'open tcp 80 192.0.2.1 1\nDONE_OK\n'",
            "printf '[\n]\n'",
            "printf '\\377\\n'",
            "i=0; while [ \"$i\" -lt 5000 ]; do printf x; i=$((i + 1)); done",
        ] {
            let scanner = TestScanner::new(script);
            let outcome = scanner
                .run(&standard_config(), &AtomicBool::new(false))
                .await;
            let Err(ScannerError::ExternalProcess {
                code,
                invalid_line_count,
                ..
            }) = outcome
            else {
                match outcome {
                    Err(error) => panic!("expected output error, got {error}; script={script:?}"),
                    Ok(_) => panic!("invalid output unexpectedly succeeded; script={script:?}"),
                }
            };
            assert!(matches!(
                code,
                "masscan_invalid_output" | "masscan_stdout_read_failed"
            ));
            assert_eq!(invalid_line_count, 1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nonzero_exit_keeps_partial_count_and_bounded_stderr() {
        let scanner = TestScanner::new(
            r#"
printf 'open tcp 80 192.0.2.1 1\n'
printf 'permission denied\n' >&2
i=0
while [ "$i" -lt 6000 ]; do printf 'long stderr progress\r' >&2; i=$((i + 1)); done
exit 7
"#,
        );
        let outcome = scanner
            .run(&standard_config(), &AtomicBool::new(false))
            .await;
        let Err(ScannerError::ExternalProcess {
            exit_code,
            result_count,
            stderr_bytes,
            stderr_truncated,
            detail,
            ..
        }) = outcome
        else {
            panic!("expected nonzero exit, got {outcome:?}")
        };
        assert_eq!(exit_code, Some(7));
        assert_eq!(result_count, 1);
        assert!(stderr_bytes > 100_000);
        assert!(stderr_truncated);
        assert!(detail.contains("permission denied"));
        assert!(detail.len() < 9000);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fragmented_records_and_long_quiet_periods_do_not_lose_results() {
        let scanner = TestScanner::new(
            "printf 'open tcp 80 '; sleep 0.3; printf '192.0.2.1 1\\n'; sleep 0.3; printf 'open tcp 443 192.0.2.1 2\\n'",
        );
        assert!(
            matches!(scanner.run(&standard_config(), &AtomicBool::new(false)).await.unwrap(), EngineOutcome::Completed(results) if results.len() == 2)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_reaps_child_during_reading_and_after_stdout_eof() {
        for close_stdout in [false, true] {
            let scanner = TestScanner::new(&format!(
                "{}\nprintf '%s' \"$$\" > \"$0.pid\"\nexec sleep 60",
                if close_stdout {
                    "exec 1>&-"
                } else {
                    "printf 'open tcp 80 192.0.2.1 1\\n'"
                }
            ));
            let cancel = AtomicBool::new(false);
            let config = standard_config();
            let started = Instant::now();
            let (outcome, pid) = tokio::join!(scanner.run(&config, &cancel), async {
                let pid = scanner.wait_for_pid().await;
                sleep(Duration::from_millis(150)).await;
                cancel.store(true, Ordering::Relaxed);
                pid
            });
            assert!(matches!(outcome.unwrap(), EngineOutcome::Cancelled));
            assert!(started.elapsed() < Duration::from_secs(3));
            assert_eq!(
                unsafe { libc::kill(pid, 0) },
                -1,
                "cancelled child still running"
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_limit_reaps_child_even_after_stdout_eof() {
        for prefix in ["exec 1>&-", "printf 'open tcp 80 192.0.2.1 1\\n'"] {
            let scanner = TestScanner::new(&format!(
                "{prefix}\nprintf '%s' \"$$\" > \"$0.pid\"\nexec sleep 60"
            ));
            let config = MasscanConfig {
                max_runtime_seconds: 1,
                ..standard_config()
            };
            let started = Instant::now();
            let Err(ScannerError::ExternalProcess { code, .. }) =
                scanner.run(&config, &AtomicBool::new(false)).await
            else {
                panic!("must time out")
            };
            assert_eq!(code, "masscan_runtime_limit_exceeded");
            assert!(started.elapsed() < Duration::from_secs(3));
            let pid: i32 = std::fs::read_to_string(scanner.path.with_extension("pid"))
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn error_marker_does_not_wait_for_a_stuck_process() {
        let scanner = TestScanner::new(
            "printf '%s' \"$$\" > \"$0.pid\"; printf 'ERROR failed\\n'; exec sleep 60",
        );
        let Err(ScannerError::ExternalProcess { code, .. }) = scanner
            .run(&MasscanConfig::default(), &AtomicBool::new(false))
            .await
        else {
            panic!("must fail")
        };
        assert_eq!(code, "masscan_invalid_output");
        let pid: i32 = std::fs::read_to_string(scanner.path.with_extension("pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    }

    #[test]
    fn parses_masscan_status_lines_and_paused_conf() {
        let (pps, pct) = parse_masscan_status_line(
            "rate:  171.23-kpps, 42.10% done,   0:02:14 remaining, found=1234",
        )
        .unwrap();
        assert!((pps - 171_230.0).abs() < 1.0);
        assert!((pct - 42.10).abs() < 0.01);

        let (pps, pct) =
            parse_masscan_status_line("rate: 1.50-Mpps, 99.90% done, waiting 10-secs").unwrap();
        assert!((pps - 1_500_000.0).abs() < 1.0);
        assert!((pct - 99.90).abs() < 0.01);

        let (pps, pct) = parse_masscan_status_line("rate: 500.00-pps, 10.00% done").unwrap();
        assert!((pps - 500.0).abs() < 0.1);
        assert!((pct - 10.0).abs() < 0.01);

        assert!(parse_masscan_status_line("permission denied").is_none());

        let paused = "# resume info\nrate = 100000.00\nseed = 5391402425458307641\nresume-index = 98765432\n";
        assert_eq!(
            parse_paused_conf(paused),
            Some((5391402425458307641, 98765432))
        );
        assert_eq!(parse_paused_conf("rate = 1000\n"), None);
    }

    #[test]
    fn estimates_packets_and_conservative_resume_index() {
        assert_eq!(estimate_target_packets("192.0.2.0/24", "80,443"), 512);
        assert_eq!(
            estimate_target_packets("192.0.2.0/24,198.51.100.0/24", "1-10,10,5-8"),
            5120
        );
        assert_eq!(safe_resume_index(10_000, 0.4, 0), 0);
        assert_eq!(safe_resume_index(10_000, 50.5, 0), 5_000);
        assert_eq!(safe_resume_index(10_000, 20.0, 4_000), 4_000);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigint_writes_paused_conf_and_resumes_from_exact_index() {
        let work_dir =
            std::env::temp_dir().join(format!("masscan-resume-work-{}", uuid::Uuid::now_v7()));
        let db_path = std::env::temp_dir().join(format!(
            "masscan-resume-db-{}.sqlite3",
            uuid::Uuid::now_v7()
        ));
        let scanner = TestScanner::new(
            r#"
if printf '%s' "$*" | grep -q -- '--resume-index 4242'; then
  printf '%s' "$*" | grep -q -- '--seed 777777' || exit 8
  printf 'rate: 125.00-kpps, 100.00%% done\r' >&2
  printf 'open tcp 443 192.0.2.1 1720000002\n'
  exit 0
fi
trap 'printf "seed = 777777\nresume-index = 4242\n" > paused.conf; exit 0' INT
printf 'open tcp 80 192.0.2.1 1720000001\n'
printf 'rate: 120.00-kpps, 35.00%% done\r' >&2
printf '%s' "$$" > "$0.pid"
while true; do sleep 1; done
"#,
        );
        let store = crate::storage::StateStore::open(db_path.clone()).unwrap();
        let scan_key = "resume-test-key".to_owned();
        let mut journal =
            crate::journal::ScanJournal::open(&store, "origin", scan_key.clone()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let preserve = Arc::new(AtomicBool::new(true));
        let progress = Arc::new(RwLock::new(None));
        let target = TargetParams {
            ip: "192.0.2.0/24".into(),
            port: "80,443".into(),
            rate: 1000,
            address_family: "ipv4".into(),
        };
        let cancel_trigger = cancel.clone();
        let pid_path = scanner.path.with_extension("pid");
        let trigger = tokio::spawn(async move {
            for _ in 0..200 {
                if pid_path.exists() {
                    sleep(Duration::from_millis(80)).await;
                    cancel_trigger.store(true, Ordering::Relaxed);
                    break;
                }
                sleep(Duration::from_millis(15)).await;
            }
        });
        let first = run_with_options(
            scanner.path.to_str().unwrap(),
            &standard_config(),
            &target,
            MasscanRunOptions {
                stage_index: 0,
                work_dir: Some(&work_dir),
                seed: Some(777777),
                resume_index: 0,
                estimated_packets: 10_000,
                initial_ports: Vec::new(),
                initial_chunk: 1,
                initial_elapsed_ms: 0,
                preserve_resume: Some(preserve),
                live_progress: Some(progress.clone()),
            },
            Some(&mut journal),
            &cancel,
        )
        .await
        .unwrap();
        trigger.await.unwrap();
        assert!(matches!(first, ResumableEngineOutcome::Cancelled));
        assert!(progress.read().await.is_none());

        let loaded = store.load_checkpoint("origin", &scan_key).unwrap().unwrap();
        assert_eq!(loaded.masscan_seed, Some(777777));
        assert_eq!(loaded.masscan_resume_index, 4242);
        assert_eq!(loaded.observations.len(), 1);

        let initial_ports = loaded
            .observations
            .into_iter()
            .filter_map(|o| match o {
                ScanObservation::Port(p) => Some(p),
                _ => None,
            })
            .collect();
        let mut journal2 = crate::journal::ScanJournal::open(&store, "origin", scan_key).unwrap();
        let second = run_with_options(
            scanner.path.to_str().unwrap(),
            &standard_config(),
            &target,
            MasscanRunOptions {
                stage_index: 0,
                work_dir: Some(&work_dir),
                seed: loaded.masscan_seed,
                resume_index: loaded.masscan_resume_index,
                estimated_packets: 10_000,
                initial_ports,
                initial_chunk: loaded.chunk + 1,
                initial_elapsed_ms: loaded.elapsed_ms,
                preserve_resume: None,
                live_progress: Some(progress.clone()),
            },
            Some(&mut journal2),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        let ResumableEngineOutcome::Completed(ports, telemetry) = second else {
            panic!("resumed scan must complete");
        };
        assert!(progress.read().await.is_none());
        assert_eq!(ports.len(), 2);
        assert!(ports.iter().any(|p| p.port == 80));
        assert!(ports.iter().any(|p| p.port == 443));
        assert!(telemetry.peak_pps >= 120_000.0);
        assert!(!work_dir.exists());

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("sqlite3.lock"));
    }

    #[test]
    fn resolve_scanner_program_absolutizes_relative_explicit_path_with_work_dir() {
        let work_dir = Path::new("/tmp/masscan-work");
        let resolved = resolve_scanner_program("./bin/masscan", Some(work_dir));
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("bin/masscan"));

        let bare = resolve_scanner_program("masscan", Some(work_dir));
        assert_eq!(bare, PathBuf::from("masscan"));

        let abs = resolve_scanner_program("/usr/bin/masscan", Some(work_dir));
        assert_eq!(abs, PathBuf::from("/usr/bin/masscan"));
    }

    #[tokio::test]
    async fn process_stderr_line_marks_wait_phase_without_zeroing_pps() {
        let mut capture = StderrCapture::default();
        let live_status = Arc::new(Mutex::new(LiveStatus::default()));
        let progress = Arc::new(RwLock::new(None));
        let mut last_publish = None;

        process_stderr_line(
            b"rate: 150.00-kpps, 50.00% done,   0:00:05 remaining, found=10",
            &mut capture,
            &live_status,
            Some(&progress),
            10_000,
            0,
            &mut last_publish,
            true,
        )
        .await;
        {
            let p = progress.read().await.clone().unwrap();
            assert_eq!(p.stage, "port_discovery");
            assert!((p.measured_pps - 150_000.0).abs() < 1.0);
        }

        process_stderr_line(
            b"rate:  0.00-kpps, 100.00% done, waiting 5-secs, found=10",
            &mut capture,
            &live_status,
            Some(&progress),
            10_000,
            0,
            &mut last_publish,
            true,
        )
        .await;
        {
            let p = progress.read().await.clone().unwrap();
            assert_eq!(p.stage, "port_discovery_wait");
            assert!((p.measured_pps - 150_000.0).abs() < 1.0);
        }
    }
}
