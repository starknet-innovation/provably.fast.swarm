use std::path::Path;

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let result = match args.as_slice() {
        [_, command, flag, output] if flag == "--output" && command == "build" => {
            provably_fast_baseline::build(Path::new(output)).map(|_| ())
        }
        [_, command, flag, output] if flag == "--output" && command == "replay" => {
            provably_fast_baseline::replay(Path::new(output))
        }
        _ => {
            eprintln!("usage: provably-fast-baseline <build|replay> --output <dir>");
            std::process::exit(2);
        }
    };
    if let Err(error) = result {
        eprintln!("{error:?}");
        std::process::exit(1);
    }
}
