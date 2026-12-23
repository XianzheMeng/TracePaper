"""Self-contained loopback demo. The SDK deliberately goes offline after authorization."""

import argparse
import threading
from pathlib import Path
from werkzeug.serving import make_server
import tracepaper as tp
from tracepaper.core import save, write
from tracepaper.server import initialize, create_app

SRC = b'correct = int(input())\nbonus = 2\nscore = correct + bonus\nprint("score", score)\n'


def experiment(dest, s):
    dest = Path(dest)
    p = tp.init(dest / "author", name="Proven print", trust=s.trust)
    s.connect(p)
    (p.root / "score.py").write_bytes(SRC)

    def offline(pin):
        write(dest / "start.txt", (pin + "\n").encode())
        p.session = None

    run = p.run_proven(
        "score.py", stdin=[96], platform_temp=True, on_authorized=offline
    )
    assert p.session is None and p.drafts(run) > 0
    s.connect(p)
    p.sync(retry=False)
    b = p.export(dest / "score.trace", runs=[run])
    s.submit(b, project_id=p.id)
    pin = (dest / "start.txt").read_text().strip()
    v = tp.review(b.path, trust=s.trust)
    result = v.verify_print(run, expected_start=pin, expected_source=SRC)
    assert result["stdout"].splitlines() == ["score 98"]
    write(dest / "score.py", SRC)
    write(dest / "stdout.txt", result["stdout"].encode())
    save(dest / "verified.json", result)
    save(dest / "trust.json", s.trust)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    state = folder / "private-server"
    trust = initialize(state)
    http = make_server("127.0.0.1", 0, create_app(state), threaded=True)
    thread = threading.Thread(target=http.serve_forever, daemon=True)
    thread.start()
    try:
        s = tp.login(
            f"http://127.0.0.1:{http.server_port}",
            trust=trust,
            token=(state / "owner.token").read_text().strip(),
        )
        print(experiment(folder, s))
    finally:
        http.shutdown()
        http.server_close()
        thread.join()


if __name__ == "__main__":
    main()
