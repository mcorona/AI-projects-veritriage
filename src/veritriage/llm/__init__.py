"""Model access.

Provider SDKs are imported only inside this package, so the rest of the system depends on one small
interface and any model can be swapped without touching the agents. Phase 0 adds the first client;
`profiles.py` already decides which model a run uses and what data it may see.
"""
