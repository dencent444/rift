use super::*;

impl RiftDb {
    /// Return the default DB path: ~/.local/share/rift/rift.duckdb
    pub fn default_path() -> PathBuf {
        let base = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp"));
        base.join(".local").join("share").join("rift")
    }
}
