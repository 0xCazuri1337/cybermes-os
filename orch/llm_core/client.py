\"\"\"LLM client for Hermes autonomous hunting agent.\"\"\"
from __future__ import annotations
import os, json, time, typing
from pathlib import Path
from .client import LLMClient, LLMResponse

def init_llm_from_config(config_path: str | None = None) -> LLMClient:
    \"\"\"Initialize LLM client from Hermes config.\"\"\"
    import yaml
    if config_path is None:
        config_path = os.environ.get(
            "HERMES_CONFIG_PATH", 
            "C:/Users/Administrator/AppData/Local/hermes/config.yaml"
        )
    try:
        with open(config_path, "r") as f:
            cfg = yaml.safe_load(f)
    except Exception as e:
        raise RuntimeError(f"Cannot load LLM config from {config_path}: {e}")
    
    model_cfg = cfg.get("model", {})
    default_model = model_cfg.get("default", "auto")
    provider = model_cfg.get("provider", "custom")
    base_url = model_cfg.get("base_url", "http://127.0.0.1:31415/v1")
    key_env = model_cfg.get("key_env", "HERMES_PROVIDER_APINEX_C447AE48_API_KEY")
    
    api_key = os.environ.get(key_env, "")
    if not api_key:
        raise RuntimeError(
            f"LLM API key not set. Set environment variable {key_env} "
            "with your provider API key."
        )
    
    model_name = os.environ.get(
        "HERMES_DEFAULT_MODEL", 
        model_cfg.get("default", "deepseek-ai-deepseek-v4-1-flash-1017")
    )
    
    client = LLMClient(
        base_url=base_url,
        api_key=api_key,
        model=model_name
    )
    return client

def validate_llm_config(config_path: str | None = None) -> dict:
    \"\"\"Validate LLM configuration without exposing credentials.\"\"\"
    import yaml
    if config_path is None:
        config_path = os.environ.get(
            "HERMES_CONFIG_PATH", 
            "C:/Users/Administrator/AppData/Local/hermes/config.yaml"
        )
    try:
        with open(config_path, "r") as f:
            cfg = yaml.safe_load(f)
    except Exception as e:
        return {"valid": False, "error": f"Cannot load config: {e}"}
    
    model_cfg = cfg.get("model", {})
    checks = []
    
    # Check required fields exist
    for field in ["default", "provider", "base_url", "key_env"]:
        has = field in model_cfg
        checks.append((f"model.{field}", has))
    
    # Check base_url format
    bu = model_cfg.get("base_url", "")
    if bu:
        checks.append(("base_url_has_value", True))
        checks.append(("base_url_starts_http", bu.startswith("http")))
    else:
        checks.append(("base_url_has_value", False))
        checks.append(("base_url_starts_http", False))
    
    # Check key_env is set (but don't return the value)
    env_val = os.environ.get(model_cfg.get("key_env", ""), "")
    checks.append(("key_env_env_var_set", bool(env_val)))
    
    valid = all(h for _, h in checks)
    return {
        "valid": valid,
        "checks": checks,
        "model_default": model_cfg.get("default"),
        "provider": model_cfg.get("provider"),
        "base_url": model_cfg.get("base_url", "")[:20] + "..." if model_cfg.get("base_url") else "",
        "key_env": model_cfg.get("key_env"),
    }
