#[derive(Debug, Clone)]
pub struct AsRepHash {
    pub username: String,
    #[allow(dead_code)]
    pub domain: String,
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct TgsHash {
    pub username: String,
    pub spn: String,
    pub domain: String,
    pub hash: String,
}
