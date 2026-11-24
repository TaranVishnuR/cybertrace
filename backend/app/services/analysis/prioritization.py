def priority_score(relevance,corroboration,temporal_relevance,source_quality,weights=(.35,.30,.15,.20)):
    factors=[relevance,corroboration,temporal_relevance,source_quality]
    if any(not 0<=v<=1 for v in factors): raise ValueError("Factors must be normalized to [0,1]")
    return {"score":round(sum(w*v for w,v in zip(weights,factors)),4),"weights":weights,"interpretation":"Review-priority aid, not probability of guilt."}
