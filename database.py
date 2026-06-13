"""SQLite-Datenbankschicht für Finanz-MCP."""

import re
import sqlite3
from pathlib import Path
from typing import Any

_MONAT_RE = re.compile(r"^\d{4}-\d{2}$")

def _validate_monat(monat: str) -> None:
    if not _MONAT_RE.match(monat):
        raise ValueError(f"Ungültiges Monatsformat '{monat}' — erwartet: YYYY-MM")

DB_PATH = Path(__file__).parent / "finanz.db"


def _conn() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    return con


def init_db() -> None:
    """Erstellt alle Tabellen falls sie noch nicht existieren."""
    with _conn() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS gegenstellen_mapping (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            gegenstelle TEXT NOT NULL UNIQUE,
            gegenstelle_pattern TEXT,
            kategorie TEXT NOT NULL,
            unterkategorie TEXT,
            typ TEXT NOT NULL,
            objekt TEXT,
            notiz TEXT,
            erstellt_am TEXT DEFAULT (date('now')),
            aktualisiert_am TEXT DEFAULT (date('now'))
        );

        CREATE TABLE IF NOT EXISTS monatsreviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monat TEXT NOT NULL UNIQUE,
            einnahmen_michael REAL,
            einnahmen_jule REAL,
            einnahmen_kindergeld REAL,
            einnahmen_miete REAL,
            einnahmen_sonstige REAL,
            ausgaben_gesamt REAL,
            ausgaben_essen REAL,
            ausgaben_kinder REAL,
            ausgaben_lifestyle REAL,
            ausgaben_mobilitaet REAL,
            ausgaben_versicherungen REAL,
            ausgaben_wohnen REAL,
            ausgaben_freizeit REAL,
            ausgaben_sonstige REAL,
            sonderausgaben REAL,
            cashflow_operativ REAL,
            sparquote_prozent REAL,
            tagesgeld_stand REAL,
            notizen TEXT,
            erstellt_am TEXT DEFAULT (date('now'))
        );

        CREATE TABLE IF NOT EXISTS budget (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kategorie TEXT NOT NULL UNIQUE,
            betrag REAL NOT NULL,
            gueltig_ab TEXT NOT NULL,
            notiz TEXT
        );
        """)


# ─── Gegenstellen-Mapping ─────────────────────────────────────────────────────

def mapping_get(gegenstelle: str) -> dict | None:
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM gegenstellen_mapping WHERE gegenstelle = ?",
            (gegenstelle,),
        ).fetchone()
        if row:
            return dict(row)
        row = con.execute(
            "SELECT * FROM gegenstellen_mapping WHERE gegenstelle_pattern IS NOT NULL"
            " AND ? LIKE gegenstelle_pattern ORDER BY id LIMIT 1",
            (gegenstelle,),
        ).fetchone()
        return dict(row) if row else None


def mapping_set(
    gegenstelle: str,
    kategorie: str,
    typ: str,
    unterkategorie: str | None = None,
    objekt: str | None = None,
    notiz: str | None = None,
    gegenstelle_pattern: str | None = None,
) -> dict:
    with _conn() as con:
        con.execute(
            """INSERT INTO gegenstellen_mapping
               (gegenstelle, gegenstelle_pattern, kategorie, unterkategorie, typ, objekt, notiz, aktualisiert_am)
               VALUES (?, ?, ?, ?, ?, ?, ?, date('now'))
               ON CONFLICT(gegenstelle) DO UPDATE SET
                 gegenstelle_pattern = excluded.gegenstelle_pattern,
                 kategorie           = excluded.kategorie,
                 unterkategorie      = excluded.unterkategorie,
                 typ                 = excluded.typ,
                 objekt              = excluded.objekt,
                 notiz               = excluded.notiz,
                 aktualisiert_am     = date('now')
            """,
            (gegenstelle, gegenstelle_pattern, kategorie, unterkategorie, typ, objekt, notiz),
        )
    return mapping_get(gegenstelle)  # type: ignore[return-value]


def mapping_list(kategorie: str | None = None) -> list[dict]:
    with _conn() as con:
        if kategorie:
            rows = con.execute(
                "SELECT * FROM gegenstellen_mapping WHERE kategorie = ? ORDER BY gegenstelle",
                (kategorie,),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT * FROM gegenstellen_mapping ORDER BY kategorie, gegenstelle"
            ).fetchall()
        return [dict(r) for r in rows]


def mapping_unmatched(gegenstellen: list[str]) -> list[str]:
    if not gegenstellen:
        return []
    result = []
    for g in gegenstellen:
        if mapping_get(g) is None:
            result.append(g)
    return result


def mapping_bulk_set(mappings: list[dict]) -> dict:
    created = 0
    updated = 0
    errors: list[str] = []
    for m in mappings:
        try:
            gegenstelle = m["gegenstelle"]
            with _conn() as con:
                existing = con.execute(
                    "SELECT id FROM gegenstellen_mapping WHERE gegenstelle = ?",
                    (gegenstelle,),
                ).fetchone()
            mapping_set(
                gegenstelle=gegenstelle,
                kategorie=m["kategorie"],
                typ=m["typ"],
                unterkategorie=m.get("unterkategorie"),
                objekt=m.get("objekt"),
                notiz=m.get("notiz"),
                gegenstelle_pattern=m.get("gegenstelle_pattern"),
            )
            if existing:
                updated += 1
            else:
                created += 1
        except Exception as exc:
            errors.append(f"{m.get('gegenstelle', '?')}: {exc}")
    return {"created": created, "updated": updated, "errors": errors}


# ─── Monatsreviews ────────────────────────────────────────────────────────────

_REVIEW_FIELDS = [
    "monat", "einnahmen_michael", "einnahmen_jule", "einnahmen_kindergeld",
    "einnahmen_miete", "einnahmen_sonstige", "ausgaben_gesamt", "ausgaben_essen",
    "ausgaben_kinder", "ausgaben_lifestyle", "ausgaben_mobilitaet",
    "ausgaben_versicherungen", "ausgaben_wohnen", "ausgaben_freizeit",
    "ausgaben_sonstige", "sonderausgaben", "cashflow_operativ",
    "sparquote_prozent", "tagesgeld_stand", "notizen",
]


def review_save(data: dict) -> dict:
    _validate_monat(data["monat"])
    cols = [f for f in _REVIEW_FIELDS if f in data]
    placeholders = ", ".join("?" for _ in cols)
    col_str = ", ".join(cols)
    values = [data[c] for c in cols]
    update_str = ", ".join(f"{c} = excluded.{c}" for c in cols if c != "monat")
    with _conn() as con:
        con.execute(
            f"""INSERT INTO monatsreviews ({col_str}) VALUES ({placeholders})
                ON CONFLICT(monat) DO UPDATE SET {update_str}""",
            values,
        )
    return review_get(data["monat"])  # type: ignore[return-value]


def review_get(monat: str) -> dict | None:
    _validate_monat(monat)
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM monatsreviews WHERE monat = ?", (monat,)
        ).fetchone()
        return dict(row) if row else None


def review_list(limit: int = 12) -> list[dict]:
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM monatsreviews ORDER BY monat DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def review_trend(kategorie: str, monate: int = 6) -> dict:
    col_map = {f: f for f in _REVIEW_FIELDS if f not in ("monat", "notizen")}
    col = col_map.get(kategorie)
    if col is None:
        return {"error": f"Unbekannte Kategorie '{kategorie}'. Gültige Werte: {list(col_map.keys())}"}
    with _conn() as con:
        # col is safe: validated against col_map whitelist above, no user input reaches here directly
        rows = con.execute(
            f"SELECT monat, {col} as wert FROM monatsreviews ORDER BY monat DESC LIMIT ?",
            (monate,),
        ).fetchall()
    data_points = [{"monat": r["monat"], "wert": r["wert"]} for r in rows]
    values = [r["wert"] for r in data_points if r["wert"] is not None]
    return {
        "kategorie": kategorie,
        "datenpunkte": list(reversed(data_points)),
        "durchschnitt": round(sum(values) / len(values), 2) if values else None,
        "min": min(values) if values else None,
        "max": max(values) if values else None,
    }


# ─── Budget ───────────────────────────────────────────────────────────────────

def budget_get() -> list[dict]:
    with _conn() as con:
        rows = con.execute("SELECT * FROM budget ORDER BY kategorie").fetchall()
        return [dict(r) for r in rows]


def budget_set(
    kategorie: str, betrag: float, gueltig_ab: str, notiz: str | None = None
) -> dict:
    _validate_monat(gueltig_ab)
    with _conn() as con:
        con.execute(
            """INSERT INTO budget (kategorie, betrag, gueltig_ab, notiz) VALUES (?, ?, ?, ?)
               ON CONFLICT(kategorie) DO UPDATE SET
                 betrag     = excluded.betrag,
                 gueltig_ab = excluded.gueltig_ab,
                 notiz      = excluded.notiz""",
            (kategorie, betrag, gueltig_ab, notiz),
        )
        row = con.execute("SELECT * FROM budget WHERE kategorie = ?", (kategorie,)).fetchone()
        return dict(row)


def budget_compare(monat: str) -> dict:
    review = review_get(monat)
    budgets = {b["kategorie"]: b["betrag"] for b in budget_get()}
    if not review:
        return {"error": f"Kein Review für {monat} gefunden."}

    ist_map = {
        "Essen":          review.get("ausgaben_essen"),
        "Kinder":         review.get("ausgaben_kinder"),
        "Lifestyle":      review.get("ausgaben_lifestyle"),
        "Mobilitaet":     review.get("ausgaben_mobilitaet"),
        "Versicherungen": review.get("ausgaben_versicherungen"),
        "Wohnen":         review.get("ausgaben_wohnen"),
        "Freizeit":       review.get("ausgaben_freizeit"),
        "Sonstiges":      review.get("ausgaben_sonstige"),
    }

    vergleich = []
    for kat, budget in budgets.items():
        ist = ist_map.get(kat)
        abweichung = round(ist - budget, 2) if ist is not None else None
        vergleich.append({
            "kategorie": kat,
            "budget": budget,
            "ist": ist,
            "abweichung": abweichung,
            "status": (
                "ok" if abweichung is not None and abweichung <= 0
                else "ueber_budget" if abweichung is not None
                else "kein_istwert"
            ),
        })
    return {"monat": monat, "vergleich": sorted(vergleich, key=lambda x: x["kategorie"])}
