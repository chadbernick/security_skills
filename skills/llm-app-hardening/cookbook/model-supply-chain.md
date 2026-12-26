# model-supply-chain (model-remote-code, model-unsafe-load, model-endpoint-cleartext, model-unpinned)

As of: 2026-12-24. OWASP LLM03:2025 Supply Chain, LLM04:2025 Data and Model Poisoning; Agentic ASI04:2026, ASI05:2026.

## What it is
- **model-remote-code (critical):** `from_pretrained(..., trust_remote_code=True)` downloads and runs Python from the model repository on load, and again on every update of an unpinned repo. Whoever controls that repo controls your host.
- **model-unsafe-load (high/medium):** a model, checkpoint, embedding or FAISS index file is unpickled: `torch.load(..., weights_only=False)` (high), `torch.load` without `weights_only=True` (medium: the default changed to safe in torch 2.6), `pickle`/`joblib`/`dill`/`cloudpickle.load` on a model or index, `numpy.load(..., allow_pickle=True)`, Keras `load_model(..., safe_mode=False)` (Lambda layers run), LangChain `load_local(..., allow_dangerous_deserialization=True)`. A crafted file runs code when it loads. LangChain's own `load()`/`loads()` (from `langchain_core.load`) rebuild objects and can pull secrets from the environment; on data a user or the model can shape this is the serialization-injection class LangChain patched in langchain-core 0.3.81 / 1.2.5 (medium: upgrade, and load only data you wrote).
- **model-endpoint-cleartext (high/medium):** the provider is reached over `http://` (`base_url`, `api_base`, `openai_api_base`, `azure_endpoint`; `baseURL` in JS). The API key and every prompt, tool result and response cross the network readable, and anyone on the path can rewrite the model's answers, and so its tool calls. High for a routable host, medium for a private address or cluster name; `localhost` is fine.
- **model-unpinned (low):** a hub model is pulled with no `revision=`; a pushed update or a taken-over account changes what you load.

## Fix (change class: local)
```python
model = AutoModel.from_pretrained("org/model", revision="3f1c2ab…", use_safetensors=True)  # no trust_remote_code
state = torch.load(path, weights_only=True)            # or safetensors.torch.load_file(path)
```
- If a model truly needs custom code: vendor the code into your repo, review it, and load with the local class.
- Prefer safetensors and GGUF over pickle formats; scan third-party files with `picklescan` / `modelscan` before loading.
- Pin `revision=` to a commit hash, mirror models into your own registry, and verify hashes in CI.
- Load models in a process with no secrets and no network beyond what inference needs.
- `https://` for every model endpoint, including an internal gateway; terminate TLS at the model server, not at a proxy in front of a plain-http hop.

## Verify
Rerun SCAN. `grep -rn trust_remote_code` is empty; CI fails if a model file's hash changes.
