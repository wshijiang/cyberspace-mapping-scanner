use crate::{error::ScannerError, scan::ScanObservation, storage::StateStore};

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Checkpoint {
    pub(crate) stage: usize,
    pub(crate) chunk: usize,
    pub(crate) elapsed_ms: u64,
    #[serde(default)]
    pub(crate) masscan_seed: Option<u64>,
    #[serde(default)]
    pub(crate) masscan_resume_index: u64,
    pub(crate) observations: Vec<ScanObservation>,
}

/// One immutable task/configuration snapshot; only completed blocks are reusable.
pub(crate) struct ScanJournal<'a> {
    backend: Backend<'a>,
    pub(crate) origin: &'a str,
    pub(crate) key: String,
    pub(crate) execution_id: Option<uuid::Uuid>,
    pub(crate) state: Checkpoint,
}

pub(crate) trait CheckpointSink {
    fn save(
        &self,
        stage: usize,
        chunk: usize,
        elapsed_ms: u64,
        observations: Option<&[ScanObservation]>,
    ) -> Result<(), ScannerError>;
    fn start_block(&self) -> Result<(), ScannerError>;
}

enum Backend<'a> {
    Local(&'a StateStore),
    Remote(&'a dyn CheckpointSink),
}

impl<'a> ScanJournal<'a> {
    pub(crate) fn open(
        store: &'a StateStore,
        origin: &'a str,
        key: String,
    ) -> Result<Self, ScannerError> {
        let state = store.load_checkpoint(origin, &key)?.unwrap_or_default();
        Ok(Self {
            backend: Backend::Local(store),
            origin,
            key,
            execution_id: None,
            state,
        })
    }

    pub(crate) fn with_execution_id(mut self, execution_id: Option<uuid::Uuid>) -> Self {
        self.execution_id = execution_id;
        self
    }

    pub(crate) fn remote(sink: &'a dyn CheckpointSink, state: Checkpoint) -> Self {
        Self {
            backend: Backend::Remote(sink),
            origin: "",
            key: String::new(),
            execution_id: None,
            state,
        }
    }

    pub(crate) fn start_block(&self) -> Result<(), ScannerError> {
        match self.backend {
            Backend::Local(store) => store.start_checkpoint_block(self.origin),
            Backend::Remote(sink) => sink.start_block(),
        }
    }

    pub(crate) fn save(
        &mut self,
        stage: usize,
        chunk: usize,
        elapsed_ms: u64,
        observations: Option<&[ScanObservation]>,
    ) -> Result<(), ScannerError> {
        match self.backend {
            Backend::Local(store) => store.save_checkpoint_with_execution(
                self.origin,
                &self.key,
                self.execution_id,
                stage,
                chunk,
                elapsed_ms,
                observations,
            )?,
            Backend::Remote(sink) => sink.save(stage, chunk, elapsed_ms, observations)?,
        }
        self.state.stage = stage;
        self.state.chunk = chunk;
        self.state.elapsed_ms = elapsed_ms;
        Ok(())
    }

    pub(crate) fn save_masscan_progress(
        &mut self,
        stage: usize,
        chunk: usize,
        elapsed_ms: u64,
        masscan_seed: u64,
        masscan_resume_index: u64,
        observations: Option<&[ScanObservation]>,
    ) -> Result<(), ScannerError> {
        match self.backend {
            Backend::Local(store) => store.save_masscan_checkpoint(
                self.origin,
                &self.key,
                self.execution_id,
                stage,
                chunk,
                elapsed_ms,
                masscan_seed,
                masscan_resume_index,
                observations,
            )?,
            Backend::Remote(sink) => sink.save(stage, chunk, elapsed_ms, observations)?,
        }
        self.state.stage = stage;
        self.state.chunk = chunk;
        self.state.elapsed_ms = elapsed_ms;
        self.state.masscan_seed = Some(masscan_seed);
        self.state.masscan_resume_index = masscan_resume_index;
        Ok(())
    }
}
