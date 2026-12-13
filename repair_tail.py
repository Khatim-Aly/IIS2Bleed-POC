import os

p = r"D:\VAPTTTTT\NemesIIS\IIS2Bleed\iis2bleed_poc.py"
d = open(p, "rb").read()
cut = d.find(b"\x00")
if cut < 0:
    print("no null bytes; nothing to repair")
    raise SystemExit(0)

clean = d[:cut]
idx = clean.rfind(b"\n")
head = clean[:idx + 1]          # ends right after 'for v in vehicle_paths:'
tail = (
    '            action_prime(t, v["path"], names)\n'
    '        print()\n'
    '\n'
    '    if args.leak:\n'
    '        acted = True\n'
    '        for v in vehicle_paths:\n'
    '            action_leak(t, v["path"], args.oob, save_dir=args.out,\n'
    '                        allow_unsafe=args.force)\n'
    '            print()\n'
    '\n'
    '    if not acted:\n'
    '        build_parser().print_help()\n'
    '        return 2\n'
    '    return rc\n'
    '\n'
    '\n'
    'if __name__ == "__main__":\n'
    '    sys.exit(main())\n'
).encode()
out = head + tail
open(p, "wb").write(out)
print("repaired: %d bytes, dropped %d null-tail bytes" % (len(out), len(d) - cut))
