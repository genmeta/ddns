pub const DHTTP_NAME_SERVICE: &str = match option_env!("DHTTP_NAME_SERVICE") {
    Some(url) => url,
    None => "https://ddns.genmeta.net",
};

pub async fn init() -> dhttp::Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    dhttp::init().await
}
