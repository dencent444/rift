use super::*;

pub(super) fn write_zip(
    zip_path: &str,
    users: BhFile<BhUser>,
    groups: BhFile<BhGroup>,
    computers: BhFile<BhComputer>,
    domains: BhFile<BhDomain>,
    ous: BhFile<BhOu>,
) -> Result<()> {
    let file = std::fs::File::create(zip_path)
        .map_err(|e| anyhow!("Cannot create zip '{}': {}", zip_path, e))?;

    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let files: &[(&str, Box<dyn Fn() -> Result<Vec<u8>>>)] = &[
        (
            "users.json",
            Box::new(|| Ok(serde_json::to_vec_pretty(&users)?)),
        ),
        (
            "groups.json",
            Box::new(|| Ok(serde_json::to_vec_pretty(&groups)?)),
        ),
        (
            "computers.json",
            Box::new(|| Ok(serde_json::to_vec_pretty(&computers)?)),
        ),
        (
            "domains.json",
            Box::new(|| Ok(serde_json::to_vec_pretty(&domains)?)),
        ),
        (
            "ous.json",
            Box::new(|| Ok(serde_json::to_vec_pretty(&ous)?)),
        ),
    ];

    for (name, gen) in files {
        zip.start_file(*name, opts)
            .map_err(|e| anyhow!("zip start_file '{}': {}", name, e))?;
        let bytes = gen()?;
        zip.write_all(&bytes)
            .map_err(|e| anyhow!("zip write '{}': {}", name, e))?;
    }

    zip.finish().map_err(|e| anyhow!("zip finish: {}", e))?;
    Ok(())
}
