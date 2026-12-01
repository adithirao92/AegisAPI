
from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="AegisAPI Mock Target", servers=[{"url": "http://127.0.0.1:9001"}])

users = {
    101: {"id": 101, "name": "Alice", "email": "alice@example.com"},
    202: {"id": 202, "name": "Bob", "email": "bob@example.com"},
}


@app.get("/api/users/{user_id}")
def get_user(user_id: int, x_user_id: int | None = Header(default=None)):
    if x_user_id is None or x_user_id not in users:
        raise HTTPException(status_code=401, detail="Unknown user")

    # Each user should only access their own record.
    if user_id != x_user_id:
        raise HTTPException(status_code=403, detail="Access denied")

    return users[user_id]
