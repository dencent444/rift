/// Hardware detection for hashcat/john recommendation.
///
/// Detects available GPUs (NVIDIA via nvidia-smi, AMD via rocm-smi / clinfo)
/// and CPU (from /proc/cpuinfo). Returns a recommendation: GPU > CPU.
use std::process::Command;

#[derive(Debug, Clone, PartialEq)]
pub enum HashcatBackend {
    /// GPU available - use `-D 2` (OpenCL/CUDA device type GPU)
    Gpu(GpuInfo),
    /// No GPU detected - use `-D 1` (CPU)
    Cpu(CpuInfo),
}

#[derive(Debug, Clone, PartialEq)]
pub struct GpuInfo {
    pub vendor: GpuVendor,
    /// Display name, e.g. "NVIDIA GeForce RTX 3090" or "AMD Radeon RX 6800 XT"
    pub name: String,
    /// VRAM in MiB (0 if unknown)
    pub vram_mib: u64,
    /// Estimated bcrypt hashes/sec at cost factor 10 (0 = unknown)
    pub estimated_bcrypt_hs: u64,
    /// Estimated NTLM hashes/sec (billions, 0 = unknown)
    pub estimated_ntlm_ghash: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CpuInfo {
    pub model: String,
    pub cores: u32,
    /// Estimated Kerberos AS-REP / TGS hashes (krb5tgs) per second
    pub estimated_krb5_khs: u64,
}

impl HashcatBackend {
    /// Detect the best available hashcat backend.
    pub fn detect() -> Self {
        if let Some(gpu) = detect_nvidia().or_else(detect_amd).or_else(detect_intel) {
            return HashcatBackend::Gpu(gpu);
        }
        HashcatBackend::Cpu(detect_cpu())
    }

    /// Hashcat `-D` flag value for this backend.
    pub fn device_type_flag(&self) -> &'static str {
        match self {
            HashcatBackend::Gpu(_) => "2",
            HashcatBackend::Cpu(_) => "1",
        }
    }

    /// Human-readable one-line description for the banner.
    pub fn description(&self) -> String {
        match self {
            HashcatBackend::Gpu(g) => format!(
                "{} [{}] VRAM {}MiB - hashcat -D 2 (GPU recommended)",
                g.name,
                match g.vendor {
                    GpuVendor::Nvidia => "NVIDIA",
                    GpuVendor::Amd => "AMD",
                    GpuVendor::Intel => "Intel",
                    GpuVendor::Other => "GPU",
                },
                g.vram_mib,
            ),
            HashcatBackend::Cpu(c) => format!(
                "{} ({} cores) - hashcat -D 1 (no GPU detected)",
                c.model, c.cores,
            ),
        }
    }

    /// Suggested hashcat command for NTLM hashes (most common AD hash type).
    pub fn hashcat_ntlm_cmd(&self, hash_file: &str, wordlist: &str) -> String {
        format!(
            "hashcat -m 1000 -D {} -a 0 {} {}",
            self.device_type_flag(),
            hash_file,
            wordlist
        )
    }

    /// Suggested hashcat command for Kerberos AS-REP hashes (-m 18200).
    pub fn hashcat_asrep_cmd(&self, hash_file: &str, wordlist: &str) -> String {
        format!(
            "hashcat -m 18200 -D {} -a 0 {} {}",
            self.device_type_flag(),
            hash_file,
            wordlist
        )
    }

    /// Suggested hashcat command for Kerberos TGS hashes (-m 13100).
    pub fn hashcat_tgs_cmd(&self, hash_file: &str, wordlist: &str) -> String {
        format!(
            "hashcat -m 13100 -D {} -a 0 {} {}",
            self.device_type_flag(),
            hash_file,
            wordlist
        )
    }

    /// Rough speed estimate for the banner.
    pub fn speed_hint(&self) -> String {
        match self {
            HashcatBackend::Gpu(g) => {
                let ntlm = if g.estimated_ntlm_ghash > 0.0 {
                    format!("{:.0}GH/s NTLM", g.estimated_ntlm_ghash)
                } else {
                    "NTLM speed unknown".into()
                };
                let krb = if g.estimated_bcrypt_hs > 0 {
                    format!(" | {}/s bcrypt", g.estimated_bcrypt_hs)
                } else {
                    String::new()
                };
                format!("~{}{}", ntlm, krb)
            }
            HashcatBackend::Cpu(c) => {
                if c.estimated_krb5_khs > 0 {
                    format!("~{}KH/s krb5tgs on CPU", c.estimated_krb5_khs)
                } else {
                    "CPU speed unknown".into()
                }
            }
        }
    }
}

// ----- NVIDIA detection -----

fn detect_nvidia() -> Option<GpuInfo> {
    let out = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?;
    let parts: Vec<&str> = first.splitn(2, ',').collect();
    let name = parts
        .first()
        .map(|s| s.trim())
        .unwrap_or("NVIDIA GPU")
        .to_string();
    let vram = parts
        .get(1)
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let (ntlm_ghash, bcrypt_hs) = estimate_nvidia_speed(&name, vram);
    Some(GpuInfo {
        vendor: GpuVendor::Nvidia,
        name,
        vram_mib: vram,
        estimated_ntlm_ghash: ntlm_ghash,
        estimated_bcrypt_hs: bcrypt_hs,
    })
}

/// Very rough NTLM/bcrypt estimates based on common NVIDIA consumer/pro GPUs.
/// These are order-of-magnitude figures for the user's benefit only.
fn estimate_nvidia_speed(name: &str, vram_mib: u64) -> (f64, u64) {
    let n = name.to_uppercase();
    // High-end: RTX 4090 / A100 / H100
    if n.contains("4090") || n.contains("A100") || n.contains("H100") {
        return (200.0, 300_000);
    }
    // RTX 3090 / 3080 Ti / 4080
    if n.contains("3090") || n.contains("3080") || n.contains("4080") {
        return (120.0, 200_000);
    }
    // RTX 3070 / 3060 / 4070
    if n.contains("3070") || n.contains("4070") {
        return (80.0, 140_000);
    }
    if n.contains("3060") || n.contains("4060") {
        return (50.0, 80_000);
    }
    // RTX 20xx
    if n.contains("2080") {
        return (60.0, 100_000);
    }
    if n.contains("2070") || n.contains("2060") {
        return (45.0, 70_000);
    }
    // GTX 10xx
    if n.contains("1080") {
        return (30.0, 50_000);
    }
    if n.contains("1070") || n.contains("1060") {
        return (20.0, 30_000);
    }
    // Fallback: estimate from VRAM (very rough linear proxy)
    let est = (vram_mib as f64 / 8192.0) * 40.0;
    (est.max(5.0), 0)
}

// ----- AMD detection -----

fn detect_amd() -> Option<GpuInfo> {
    // Try rocm-smi first, then clinfo
    let out = Command::new("rocm-smi")
        .args(["--showproductname", "--csv"])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            let name = text
                .lines()
                .nth(1)
                .and_then(|l| l.split(',').nth(1))
                .unwrap_or("AMD GPU")
                .trim()
                .to_string();
            if !name.is_empty() && name != "AMD GPU" {
                return Some(GpuInfo {
                    vendor: GpuVendor::Amd,
                    name,
                    vram_mib: 0,
                    estimated_ntlm_ghash: 40.0,
                    estimated_bcrypt_hs: 60_000,
                });
            }
        }
    }
    // Fallback: clinfo
    let out = Command::new("clinfo").args(["--raw"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let name = text
        .lines()
        .find(|l| l.contains("CL_DEVICE_NAME") && l.to_uppercase().contains("AMD"))
        .and_then(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))?;
    Some(GpuInfo {
        vendor: GpuVendor::Amd,
        name,
        vram_mib: 0,
        estimated_ntlm_ghash: 30.0,
        estimated_bcrypt_hs: 50_000,
    })
}

// ----- Intel GPU detection -----

fn detect_intel() -> Option<GpuInfo> {
    let out = Command::new("clinfo").args(["--raw"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let name = text
        .lines()
        .find(|l| l.contains("CL_DEVICE_NAME") && l.to_uppercase().contains("INTEL"))
        .and_then(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))?;
    Some(GpuInfo {
        vendor: GpuVendor::Intel,
        name,
        vram_mib: 0,
        estimated_ntlm_ghash: 5.0,
        estimated_bcrypt_hs: 10_000,
    })
}

// ----- CPU fallback -----

fn detect_cpu() -> CpuInfo {
    let (model, cores) = read_cpuinfo();
    // Rough estimate: 1 thread = ~200KH/s krb5tgs on modern x86
    let estimated_krb5_khs = (cores as u64) * 200;
    CpuInfo {
        model,
        cores,
        estimated_krb5_khs,
    }
}

fn read_cpuinfo() -> (String, u32) {
    let Ok(content) = std::fs::read_to_string("/proc/cpuinfo") else {
        return cpu_fallback();
    };
    let model = content
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Unknown CPU".into());
    let cores = content
        .lines()
        .filter(|l| l.starts_with("processor"))
        .count() as u32;
    (model, cores.max(1))
}

#[cfg(not(target_os = "linux"))]
fn cpu_fallback() -> (String, u32) {
    ("Unknown CPU".into(), 1)
}
#[cfg(target_os = "linux")]
fn cpu_fallback() -> (String, u32) {
    ("Unknown CPU".into(), 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_runs_without_panic() {
        // Should not panic regardless of whether GPU tools are present
        let backend = HashcatBackend::detect();
        let desc = backend.description();
        assert!(!desc.is_empty());
    }

    #[test]
    fn device_type_flag_values() {
        let gpu_info = GpuInfo {
            vendor: GpuVendor::Nvidia,
            name: "Test GPU".into(),
            vram_mib: 8192,
            estimated_ntlm_ghash: 100.0,
            estimated_bcrypt_hs: 100_000,
        };
        let cpu_info = CpuInfo {
            model: "Test CPU".into(),
            cores: 8,
            estimated_krb5_khs: 1600,
        };
        assert_eq!(HashcatBackend::Gpu(gpu_info).device_type_flag(), "2");
        assert_eq!(HashcatBackend::Cpu(cpu_info).device_type_flag(), "1");
    }

    #[test]
    fn hashcat_cmd_includes_device_type() {
        let cpu = HashcatBackend::Cpu(CpuInfo {
            model: "i7".into(),
            cores: 8,
            estimated_krb5_khs: 1600,
        });
        let cmd = cpu.hashcat_asrep_cmd("hashes.txt", "rockyou.txt");
        assert!(cmd.contains("-D 1"), "CPU backend must use -D 1");
        assert!(cmd.contains("-m 18200"), "AS-REP command must use -m 18200");
    }

    #[test]
    fn nvidia_speed_estimate_rtx4090() {
        let (ntlm, bcrypt) = estimate_nvidia_speed("NVIDIA GeForce RTX 4090", 24576);
        assert!(ntlm >= 100.0, "RTX 4090 NTLM estimate must be >=100GH/s");
        assert!(bcrypt > 0, "RTX 4090 bcrypt estimate must be non-zero");
    }

    #[test]
    fn parse_build_number_formats() {
        use crate::recon::cve::zerologon_vuln_for_build;
        // Also verify the helper parses both "10.0 (14393)" and dotted formats
        let (_, m1) = zerologon_vuln_for_build("Windows Server 2016", "10.0 (14393)");
        let (v2, _) = zerologon_vuln_for_build("Windows Server 2016", "10.0 (14393.100)");
        assert!(m1, "base RTM must require manual check");
        assert!(v2, "RTM + sub-patch below threshold must be vulnerable");
    }
}
