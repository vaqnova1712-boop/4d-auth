# vaqnova-4d-auth

[4D Auth](https://github.com/vaqnova1712-boop/4d-auth) for Python: passkey + 4D key approval for each payment, with a hash-chained ledger. Works with **FastAPI**, **Django** and **Flask**.

```bash
pip install "vaqnova-4d-auth[all]"     # core + FastAPI router + SQLAlchemy store
```

## FastAPI

```python
from fastapi import FastAPI
from sqlalchemy import create_engine
from fourd_auth import FourD, SQLStore
from fourd_auth.fastapi import fourd_router

store = SQLStore(create_engine("postgresql+psycopg://..."))
store.create_tables()          # or run postgres.sql

def move_money(tx: dict) -> None:
    ...  # every check passed; tx has id, user_id, payee, amount, currency. Make it idempotent by tx["id"].

fourd = FourD(rp_id="vaqnova.com", rp_name="Vaqnova", origins=["https://vaqnova.com"],
              store=store, on_approved=move_money)

app = FastAPI()
app.include_router(fourd_router(fourd, get_current_user), prefix="/api/4d")
# get_current_user is your dependency: return {"id": ..., "name": ...} or None
```

## Django

```python
import json
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_POST

@login_required
@require_POST
def fourd_view(request, action):
    user = {"id": str(request.user.pk), "name": request.user.get_username()}
    status, data = fourd.handle(action, user, json.loads(request.body or b"{}"))
    return JsonResponse(data, status=status)

# urls.py: path("api/4d/<str:action>", fourd_view)
```

Send the CSRF token from the browser: `createFourDClient({ headers: { 'X-CSRFToken': csrftoken } })`.

## Flask

```python
@app.post("/api/4d/<action>")
@login_required
def fourd_view(action):
    status, data = fourd.handle(action, {"id": str(current_user.id)}, request.get_json(silent=True) or {})
    return data, status
```

## API

`FourD(rp_id, origins, store, rp_name=None, tx_ttl_ms=60000, max_fails=5, lock_ms=900000, on_approved=None)`

- `handle(action, user, body) -> (status, dict)`
- `verify_ledger() -> {"ok", "blocks", "bad"}`
- Stores: `SQLStore(engine)` (Postgres, MySQL, SQLite), `MemoryStore()` for tests, or your own class with the same methods.

MIT © Vaqnova
