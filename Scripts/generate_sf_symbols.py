"""Refresh the offline SF Symbols name index on a recent Mac. No artwork is copied."""
from pathlib import Path
import plistlib

metadata = Path("/System/Library/CoreServices/CoreGlyphs.bundle/Contents/Resources")
destination = (Path(__file__).resolve().parents[1] /
               "Sources/Packages/Sources/SSHClient/Resources/SFSymbols.txt")


def read(filename):
    return plistlib.loads((metadata / filename).read_bytes())


availability = read("name_availability.plist")
releases = availability["year_to_release"]
names = availability["symbols"]
aliases = read("name_aliases.strings")
groups = {name: [name] for name in read("symbol_order.plist")}
for name in sorted(names.keys() - groups.keys()):
    groups[aliases[name]].append(name)


def entry(name):
    version = releases[names[name]]["macOS"]
    return f"{name}@{version}"


# One symbol per line. Keep old names searchable and usable on older systems.
assert set(names) == {name for group in groups.values() for name in group}
destination.write_text("".join(" ".join(map(entry, group)) + "\n" for group in groups.values()))
print(f"{len(groups)} symbols, {len(names)} names")
