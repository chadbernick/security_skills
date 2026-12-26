# rag-isolation (vector-query-unscoped, memory-unscoped)

As of: 2026-12-24. OWASP LLM08:2025 Vector and Embedding Weaknesses, LLM02:2025; Agentic ASI06:2026 Memory and Context Poisoning.

## What it is
- **vector-query-unscoped (medium, high in multi-tenant code):** a vector search (LangChain `similarity_search` / `as_retriever`, LlamaIndex `as_query_engine`, Pinecone `index.query`, Qdrant `search`/`query_points`, Chroma `collection.query`, Weaviate, Milvus, pgvector) has no metadata filter, namespace or partition. Every user's documents are searchable by every user, and one poisoned document reaches everyone. SCAN raises it to high when the code mentions tenant or org ids.
- **memory-unscoped (high):** chat history or agent memory is loaded by an id from the request: a LangGraph `thread_id`, a `session_id` for `RunnableWithMessageHistory` or a message-history store, a mem0/Zep `user_id`. Sending another id reads (and writes into) someone else's conversation: chat-history IDOR and persistent memory poisoning.

## Fix (change class: local)
```python
# vector search: filter server-side on the caller's tenant (and ACL), never on a value the model or user picks
docs = store.similarity_search(q, k=4, filter={"tenant_id": session.tenant_id})
retriever = store.as_retriever(search_kwargs={"filter": {"tenant_id": session.tenant_id}})
# Pinecone: namespace=session.tenant_id; Qdrant: query_filter=Filter(must=[FieldCondition(key="tenant_id", ...)])
```
```python
# memory: derive the thread from the authenticated user, or check ownership first
thread_id = f"{session.user_id}:{body['conversation']}"
if not conversations.owned_by(body["conversation"], session.user_id):
    raise PermissionError
graph.invoke(state, config={"configurable": {"thread_id": thread_id}})
```
- Separate indexes (or namespaces) per tenant for strong isolation; a filter is only as good as every code path remembering it.
- Record the source and owner of every chunk at ingest; drop chunks from untrusted sources from high-trust workflows; sign or hash corpora you control.

## Verify
Rerun SCAN. Regression test: index a document as tenant A, query as tenant B, assert nothing comes back; load thread `A:1` as user B, assert it's refused.
