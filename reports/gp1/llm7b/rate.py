import csv, glob, os, sys
D = os.path.dirname(os.path.abspath(__file__))
who = sys.argv[1] if len(sys.argv) > 1 else input("your name (omar/moaz): ").strip()
out = os.path.join(D, f"ratings_{who}.csv")
done = {}
if os.path.exists(out):
    for r in csv.DictReader(open(out)):
        if r.get("realism", "").strip():
            done[r["code"]] = r
codes = sorted(os.path.basename(f)[:-4] for f in glob.glob(os.path.join(D, "blind", "R*.txt")))
def save():
    with open(out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["code", "realism", "consistency", "enticement"])
        for c in codes:
            r = done.get(c); w.writerow([c] + ([r["realism"], r["consistency"], r["enticement"]] if r else ["", "", ""]))
for i, c in enumerate(codes, 1):
    if c in done:
        continue
    os.system("clear")
    print(open(os.path.join(D, "blind", c + ".txt")).read())
    print("-" * 70)
    while True:
        a = input(f"[{i}/{len(codes)}] {c}  realism consistency enticement (1-5, e.g. 4 5 3), q = quit: ").split()
        if a == ["q"]:
            save(); sys.exit(f"saved {len(done)}/{len(codes)} -> {out}")
        if len(a) == 3 and all(x in "12345" and len(x) == 1 for x in a):
            done[c] = dict(zip(["realism", "consistency", "enticement"], a)); save(); break
        print("three numbers from 1 to 5, separated by spaces")
print(f"done: {len(done)}/{len(codes)} -> {out}")
