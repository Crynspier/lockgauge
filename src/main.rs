fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = lockgauge::cli::run_from_args(&args);
    std::process::exit(code);
}
