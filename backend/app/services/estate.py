"""Loading and changing source data: sample estate, CSV upload, single-row edits, simulated outages."""
from sqlalchemy import delete, insert, select, update

from ..connectors.schema import OBSERVED, SOURCES, clean, parse_csv
from ..core import audit, db
from ..core.clock import today
from ..core.config import feeds, settings
from ..core.errors import AppError, conflict, not_found
from ..sample_data import build
from . import pipeline, scan


def demo_only():
    if not settings().demo:
        raise conflict("This is only available in DEMO mode.")


def known(source):
    if source not in SOURCES:
        raise not_found("That source")


def editable(source, scans=False):
    known(source)
    if source in feeds():
        raise conflict("This source is read from a live feed, so it is changed in the source system itself.")
    if source == "scan" and not scans:
        raise conflict("Server scans are sent by the collector, so they cannot be typed in or uploaded.")


def reset_demo(c, actor, days_ago=0):
    """Empty every working table and load the sample estate again, as it was some days ago. Users and the audit log are kept."""
    demo_only()
    for t in (db.plan, db.finding_event, db.finding, db.review, db.link, db.asset, db.run, db.snapshot, db.source_row, db.source_state, db.scan_detail, db.scan_item, db.scan_change, db.ai_note):
        c.execute(delete(t))
    for key, value in dict(clock_offset=-days_ago, clock_goal=None, own_files=False).items():
        db.set_setting(c, key, value)
    db.set_setting(c, "sample_day", today(c).isoformat())
    rows, _ = build(today(c))
    scan.store_sample(c, rows["scan"])
    for s, items in rows.items():
        pipeline.replace_rows(c, db.source_row, s, items)
        pipeline.save_state(c, s, dict(status="learning", history=[len(items)], accepted=True))
    audit.record(c, actor, "demo.reset")


def upload(c, who, source, content, skip_bad):
    editable(source)
    good, errors = parse_csv(source, content)
    if not good or (errors and not skip_bad):
        raise AppError("The file was not loaded. Nothing was changed.", 422, "bad_file",
                       dict(good=len(good), bad=len(errors), errors=[{k: e[k] for k in ("line", "problem")} for e in errors[:100]]))
    before = len(pipeline.load(c, db.source_row, source))
    pipeline.replace_rows(c, db.source_row, source, good)
    st = pipeline.get_states(c)[source]
    # The person uploading states that this is the full list, so it becomes the new normal size.
    st.update(history=[len(good)], accepted=True, outage=None, rejected=errors[:5000], status="learning" if st["status"] == "not_connected" else st["status"])
    pipeline.save_state(c, source, st)
    db.set_setting(c, "own_files", True)
    audit.record(c, who["username"], "source.uploaded", source=source, before=before, after=len(good), skipped=len(errors))
    return dict(loaded=len(good), skipped=len(errors), before=before)


def save_row(c, who, source, key, values):
    editable(source)
    spec = SOURCES[source]
    old = db.one(c, select(db.source_row).where(db.source_row.c.source == source, db.source_row.c.key == key)) if key else None
    if key and not old:
        raise not_found("That record")
    merged = {**(old["data"] if old else {}), **{k: v for k, v in values.items() if k in spec["fields"]}}
    day = today(c).isoformat()
    if source in OBSERVED:
        was = old["data"]["power_state"] if old else None
        good, _ = clean(source, [merged])
        state = next(iter(good.values()))["power_state"] if good else None
        if state == "stopped" and was != "stopped" and "stopped_on" not in {k for k, v in values.items() if v and v != (old or {"data": {}})["data"].get(k)}:
            merged["stopped_on"] = day
        if state == "running":
            merged["stopped_on"] = None
    if source == "cmdb" and str(merged.get("status", "")).lower() == "retired" and not merged.get("retired_on"):
        merged["retired_on"] = day
    if source == "decommissions" and str(merged.get("status", "")).lower() in ("completed", "closed", "done") and not merged.get("completed_on"):
        merged["completed_on"] = day
    good, errors = clean(source, [merged])
    if errors:
        raise AppError(errors[0]["problem"][:1].upper() + errors[0]["problem"][1:] + ".", 422, "bad_record")
    new_key, row = next(iter(good.items()))
    if old and new_key != key:
        raise AppError(f"{spec['key']} cannot be changed. Remove the record and add a new one.")
    if old:
        c.execute(update(db.source_row).where(db.source_row.c.source == source, db.source_row.c.key == key).values(data=row))
    else:
        if db.one(c, select(db.source_row.c.key).where(db.source_row.c.source == source, db.source_row.c.key == new_key)):
            raise conflict(f"{new_key} already exists.")
        c.execute(insert(db.source_row).values(source=source, key=new_key, data=row))
        st = pipeline.get_states(c)[source]
        if st["status"] == "not_connected":
            pipeline.save_state(c, source, dict(st, status="learning"))
    changed = {k: v for k, v in row.items() if not old or old["data"].get(k) != v}
    audit.record(c, who["username"], "record.saved", source=source, record=new_key, changed=changed)
    return row


def delete_row(c, who, source, key):
    editable(source, scans=True)
    if not c.execute(delete(db.source_row).where(db.source_row.c.source == source, db.source_row.c.key == key)).rowcount:
        raise not_found("That record")
    if source == "scan":
        scan.forget(c, key)
    audit.record(c, who["username"], "record.removed", source=source, record=key)


def set_outage(c, who, source, outage):
    demo_only()
    editable(source, scans=True)
    st = pipeline.get_states(c)[source]
    if st["status"] == "not_connected":
        raise conflict("This source has no data yet.")
    st["outage"] = outage
    pipeline.save_state(c, source, st)
    audit.record(c, who["username"], "source.outage_simulated", source=source, outage=outage)


def accept_baseline(c, who, source):
    """An administrator confirms that the latest record count is right."""
    known(source)
    st = pipeline.get_states(c)[source]
    if st.get("outage") or st.get("count") is None or not st["count"]:
        raise conflict("The latest read failed or is empty, so it cannot become the new normal.")
    st.update(history=[st["count"]], accepted=True)
    pipeline.save_state(c, source, st)
    audit.record(c, who["username"], "source.count_accepted", source=source, count=st["count"])
