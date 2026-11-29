---
description: Compare blocking run(), non-blocking start(), and coroutine-based listen_coroutine() modes, plus graceful shutdown with stop().
---

# Listening & Lifecycle

Every attached `sender_id` gets its own independent MCS TLS connection, heartbeat loop, stream ACK counters, and reconnect loop.

## Attaching Apps with `add_app()`

Call [`add_app()`][pullkin.Pullkin.add_app] before starting any listener:

```python
await pullkin.add_app(
    sender_id="123456789012",
    credentials=creds,
    persistent_ids=saved_ids,  # optional set[str], defaults to empty set
    timeout=10,                # login/connect timeout in seconds
)
```

`add_app()` performs a GCM check-in, opens a TLS connection to `mtalk.google.com:5228`, sends an MCS `LoginRequest`, and waits for `LoginResponse`. If connection or login times out or fails, partial socket resources are cleaned up automatically.

## Three Ways to Receive Notifications

=== "Blocking (`run`)"

    [`run()`][pullkin.Pullkin.run] starts background listeners for the given `sender_ids` (or all attached apps when `sender_ids=None`) and awaits them until stopped or cancelled:

    ```python
    await pullkin.add_app(SENDER_ID, creds)
    try:
        await pullkin.run()
    finally:
        await pullkin.stop()
    ```

=== "Non-blocking (`start`)"

    [`start()`][pullkin.Pullkin.start] launches listener tasks in the background and immediately returns `list[asyncio.Task]`, ideal when embedding Pullkin inside a web server, bot, or worker:

    ```python
    await pullkin.add_app(SENDER_ID, creds)
    tasks = await pullkin.start()

    # ... run your application ...

    await pullkin.stop()
    ```

=== "Manual Coroutine (`listen_coroutine`)"

    [`listen_coroutine()`][pullkin.Pullkin.listen_coroutine] gives you pull-based control. Pass a specific `sender_id`, or `None` to multiplex across all attached apps:

    ```python
    coroutine = await pullkin.listen_coroutine()  # None = all attached apps
    try:
        while True:
            message = await coroutine.asend(None)
            if message is not None:
                print("Received:", message)
    finally:
        await coroutine.aclose()
        await pullkin.stop()
    ```

!!! info "Difference between `run()`/`start()` and `listen_coroutine()`"
    `run()` and `start()` manage heartbeats and automatic reconnection for you. `listen_coroutine()` gives you low-level packet-by-packet control without the reconnect loop.

## Graceful Shutdown with `stop()`

Always call [`stop()`][pullkin.Pullkin.stop] when shutting down:

- `await pullkin.stop()` closes **all** attached apps, stops their heartbeat/listener tasks, and closes the shared `httpx.AsyncClient`.
- `await pullkin.stop(sender_id)` stops and removes only the specified app; once the last app is removed, the shared HTTP client is closed automatically.
