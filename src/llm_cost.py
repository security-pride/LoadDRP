# llm_cost.py

LLM_COST = {
    "prompt_tokens": 0,
    "completion_tokens": 0,
    "total_tokens": 0,
    "calls": 0
}

DEEPSEEK_V3_PRICE = {
    "prompt": 2.0 / 1_000_000,       # ¥ / token
    "completion": 8.0 / 1_000_000    # ¥ / token
}

def calculate_llm_cost():
    prompt_cost = LLM_COST["prompt_tokens"] * DEEPSEEK_V3_PRICE["prompt"]
    completion_cost = LLM_COST["completion_tokens"] * DEEPSEEK_V3_PRICE["completion"]
    return prompt_cost + completion_cost
