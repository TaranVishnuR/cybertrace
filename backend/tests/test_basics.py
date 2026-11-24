from app.services.analysis.prioritization import priority_score
def test_priority_score_bounded():
    assert priority_score(1,1,1,1)["score"] == 1.0
