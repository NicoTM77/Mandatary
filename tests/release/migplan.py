"""The migration scenario's plan, derived from the repository's own migration files instead of hard-coded offsets.

The release acceptance (recovery.migration) lowers a COPY of a populated store with the repository's down-migrations and
starts the release image on it. Three facts decide what it must prove, and each one moves when a migration is added:

  * REFUSE  - the lossy migration (usage_unmatched_denials) refuses to go DOWN over real data. The store must stop AT
              that migration's version, i.e. the downgrade target is the version BELOW it. Counting from the newest
              version (`cur - 2`) silently stopped being that migration the day a newer one was added.
  * PRIOR   - the immediately previous schema is exactly `cur - 1`, whatever the migrations in between do.
  * FORWARD - the tables the NEWEST migration creates are absent at N-1 and present again after the upgrade; checking a
              fixed list of older tables would pass vacuously.

Pure functions, no I/O beyond reading the migration directory, so tests/release/test_release.py pins them.
"""
import os
import re

LOSSY_MIGRATION = "usage_unmatched_denials"

_NAME = re.compile(r"^(\d+)_([A-Za-z0-9_]+)\.sql$")
_CREATE_TABLE = re.compile(r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_LINE_COMMENT = re.compile(r"--[^\n]*")


def migrations(directory):
    """Sorted [(version, name, path)] of the goose SQL migrations in a directory."""
    out = []
    for f in os.listdir(directory):
        m = _NAME.match(f)
        if m:
            out.append((int(m.group(1)), m.group(2), os.path.join(directory, f)))
    out.sort()
    return out


def up_tables(path):
    """The tables a migration creates on the way UP (TEMP stash tables are not matched, they never survive it)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    up = _LINE_COMMENT.sub("", text.split("-- +goose Down", 1)[0])  # prose in a comment is not a table
    return sorted(set(_CREATE_TABLE.findall(up)))


def plan(directory):
    """{cur, lossy, refuse_to, prior, new_tables}. Raises ValueError when the layout cannot support the scenario."""
    ms = migrations(directory)
    if not ms:
        raise ValueError("no migrations in %s" % directory)
    versions = [v for v, _, _ in ms]
    if versions != list(range(versions[0], versions[0] + len(versions))):
        raise ValueError("migration versions are not consecutive: %s" % versions)
    cur = versions[-1]
    lossy = [v for v, name, _ in ms if name == LOSSY_MIGRATION]
    if len(lossy) != 1:
        raise ValueError("expected exactly one %s migration, found %d" % (LOSSY_MIGRATION, len(lossy)))
    lossy = lossy[0]
    if lossy >= cur:
        raise ValueError("the newest migration (%d) is the lossy one: there is no N-1 above it to refuse from" % cur)
    return {
        "cur": cur,
        "lossy": lossy,
        "refuse_to": lossy - 1,  # the down-migration of `lossy` is the one that must refuse; the store stops AT `lossy`
        "prior": cur - 1,
        "new_tables": up_tables(ms[-1][2]),
    }
