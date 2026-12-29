from app.database import get_db
from app.services import run_demo
from dashboard.owasp_llm_top10 import build_model_owasp_rows, build_portfolio_owasp_rows


def test_model_owasp_rows_map_redteam_and_governance_signals() -> None:
    run_demo()
    model = get_db().get_model("MODEL-001")
    assert model is not None

    rows = {row["OWASP"]: row for row in build_model_owasp_rows(model)}

    assert rows["LLM01"]["Status"] == "Pass"
    assert rows["LLM02"]["Coverage"] == "Direct"
    assert rows["LLM05"]["Status"] == "Fail"
    assert rows["LLM03"]["Status"] == "No signal"
    assert rows["LLM06"]["Status"] == "Fail"
    assert rows["LLM09"]["Status"] == "Warn"


def test_portfolio_owasp_rows_include_supply_chain_signal() -> None:
    run_demo()
    db = get_db()

    rows = {row["OWASP"]: row for row in build_portfolio_owasp_rows(db.get_models(), db.get_findings())}

    assert rows["LLM01"]["Coverage"] == "Direct"
    assert rows["LLM03"]["Status"] == "Fail"
    assert rows["LLM03"]["Open signals"] >= 1
    assert rows["LLM04"]["Status"] == "No signal"
