use peerloom::app::{self, Args, EXIT_USAGE};
use std::process::ExitCode;

const USAGE: &str = "peerloom: a BitTorrent core over loopback

  peerloom gen-payload  --out DIR [--name N] [--seed N] [--size-mb M] [--files K]
  peerloom make-torrent --root DIR --name N --out FILE [--piece-kib 256] [--sha256] [--announce URL]
  peerloom info         --torrent FILE
  peerloom keygen       --out FILE [--seed N]
  peerloom sign         --torrent FILE --key FILE --seq N --out FILE
  peerloom verify-sig   --torrent FILE --sig FILE --trust HEX [--seen-file FILE]
  peerloom verify-piece --torrent FILE --index I --file PIECE
  peerloom seed         --torrent FILE --root DIR [--port P] [--label L] [--fault none|corrupt:PCT:SEED|drop:N]
                        [--dht-bootstrap ADDR] [--tracker URL]...
  peerloom leech        (--torrent FILE | --magnet LINK | --post FILE --post-content FILE) --out DIR [--peer ADDR]...
                        [--dht-bootstrap ADDR] [--tracker URL]... [--min-peers N]
                        [--trust HEX --sig FILE [--seen-file FILE]] [--trust HEX [--post-seen-file FILE]]
                        [--stop-after N] [--json FILE]
  peerloom tracker      [--port P] [--fault none|failure:TEXT|garbage|uneven|http500|oversize|silent|wrong-txid|drop:N]
  peerloom polycentric-post   --torrent FILE --key FILE --seq N --out-event FILE --out-content FILE
                              [--identity NAME] [--text TEXT] [--tracker URL]... [--peer ADDR]...
  peerloom polycentric-verify --post FILE --post-content FILE --trust HEX [--torrent FILE] [--post-seen-file FILE]
  peerloom dht-sim      [--nodes N] [--seed S] [--dead PCT] [--lookups N] [--timeout-ms MS]
  peerloom swarm-demo   [--size-mb M] [--seed S]
  peerloom tracker-demo [--size-mb M] [--seed S]
";

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = raw.split_first() else {
        eprint!("{USAGE}");
        return ExitCode::from(EXIT_USAGE as u8);
    };
    let args = match Args::parse(rest) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("peerloom: {e}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE as u8);
        }
    };
    let result: Result<i32, String> = match cmd.as_str() {
        "gen-payload" => app::gen_payload(&args).map(|_| 0),
        "make-torrent" => app::make_torrent(&args).map(|_| 0),
        "info" => app::info(&args).map(|_| 0),
        "keygen" => app::keygen(&args).map(|_| 0),
        "sign" => app::sign_cmd(&args).map(|_| 0),
        "verify-sig" => app::verify_sig(&args).map(|_| 0),
        "verify-piece" => app::verify_piece(&args).map(|_| 0),
        "seed" => app::seed(&args).map(|_| 0),
        "leech" => app::leech(&args),
        "tracker" => app::tracker_cmd(&args).map(|_| 0),
        "polycentric-post" => app::polycentric_post(&args).map(|_| 0),
        "polycentric-verify" => match app::polycentric_verify(&args) {
            Ok(()) => Ok(0),
            Err(e) => {
                println!("post rejected: {e}");
                Ok(app::EXIT_MANIFEST)
            }
        },
        "dht-sim" => app::dht_sim_cmd(&args).map(|_| 0),
        "swarm-demo" => app::swarm_demo(&args).map(|_| 0),
        "tracker-demo" => app::tracker_demo(&args).map(|_| 0),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(EXIT_USAGE as u8);
        }
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("peerloom: {e}");
            ExitCode::from(1)
        }
    }
}
