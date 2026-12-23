if __name__ == "__main__":
    import tracepaper as tp
    tp.autorun(__file__)

    import sys
    from pathlib import Path
    from scoring import count

    value = count(Path("labels.txt").read_text(encoding="utf8"), int(sys.argv[1]) if len(sys.argv)>1 else 0)
    print("score",value)
    Path("result.txt").write_text(str(value),encoding="utf8")

