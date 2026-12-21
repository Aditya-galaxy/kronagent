# The public, read-only Kronagent demo: the released image plus a fixed state
# built by build_state.py. KRONAGENT_DEMO refuses every write before any
# handler runs; with no live source configured, the agent loop stays off and
# only the console serves. Deploy from this directory (see README.md).
FROM ghcr.io/aditya-galaxy/kronagent:0.2.4

COPY --chown=kronagent:kronagent state/ /app/demo-state/

ENV KRONAGENT_DEMO=true \
    KRONAGENT_DRY_RUN=true \
    KRONAGENT_STATE_DIR=/app/demo-state

EXPOSE 8080
CMD ["kronagent-serve", "--host", "0.0.0.0", "--port", "8080"]
