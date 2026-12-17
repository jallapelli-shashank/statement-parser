import base64
import io
import json
import os
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from pypdf import PdfReader, PdfWriter

app = FastAPI()

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]
GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
SUPABASE_URL = os.environ["SUPABASE_URL"].rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
PDF_PASSWORDS: dict[str, dict[str, list[str]]] = json.loads(
    os.environ.get("PDF_PASSWORDS_JSON", "{}")
)


class StatementPayload(BaseModel):
    user_id: str
    sender: str
    filename: str = "statement.pdf"
    pdf_base64: str


def get_candidate_passwords(user_id: str, sender: str) -> list[str]:
    user_rules = PDF_PASSWORDS.get(user_id, {})
    sender_lower = sender.lower()
    candidates: list[str] = []

    for domain_key, pw_list in user_rules.items():
        if domain_key != "default" and domain_key.lower() in sender_lower:
            candidates.extend(pw_list)

    candidates.extend(user_rules.get("default", []))
    # Preserve order while deduplicating
    return list(dict.fromkeys(candidates))


def unlock_pdf(pdf_bytes: bytes, passwords: list[str]) -> bytes:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    if not reader.is_encrypted:
        return pdf_bytes

    unlocked = False
    for pw in passwords:
        if reader.decrypt(pw):
            unlocked = True
            break

    if not unlocked:
        raise HTTPException(
            status_code=422,
            detail="Could not decrypt PDF with any configured password for this user/sender.",
        )

    writer = PdfWriter(clone_from=reader)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


async def extract_with_gemini(pdf_bytes: bytes) -> dict[str, Any]:
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{GEMINI_MODEL}:generateContent?key={GEMINI_API_KEY}"
    )
    payload = {
        "contents": [
            {
                "parts": [
                    {
                      "text": (
                          "Extract credit card statement details from this PDF. "
                          "Return ONLY valid JSON with these exact keys: "
                          '{ "last_four": "1234", "total_amount_due": 12450, '
                          '"statement_month": "12", "statement_year": "2026" }. '
                          "Use the exact 4-digit card suffix, numeric total amount due "
                          "(no commas or currency symbols), 2-digit month number (01 to 12), "
                          "and 4-digit year."
                      )
                    },
                    {
                        "inline_data": {
                            "mime_type": "application/pdf",
                            "data": base64.b64encode(pdf_bytes).decode("ascii"),
                        }
                    },
                ]
            }
        ],
        "generationConfig": {"response_mime_type": "application/json"},
    }

    async with httpx.AsyncClient(timeout=45.0) as client:
        res = await client.post(url, json=payload)
        if res.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Gemini error: {res.text}")
        data = res.json()

    text = data["candidates"][0]["content"]["parts"][0]["text"]
    return json.loads(text)


async def find_card_and_insert_bill(user_id: str, extracted: dict[str, Any]) -> dict[str, Any]:
    headers = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
        "Content-Type": "application/json",
    }
    last_four = str(extracted["last_four"]).strip()

    async with httpx.AsyncClient(timeout=15.0) as client:
        card_res = await client.get(
            f"{SUPABASE_URL}/rest/v1/card",
            headers=headers,
            params={
                "select": "id,user_id",
                "user_id": f"eq.{user_id}",
                "number_suffix": f"eq.{last_four}",
                "limit": "1",
            },
        )
        if card_res.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Card lookup error: {card_res.text}")

        cards = card_res.json()
        if not cards:
            raise HTTPException(
                status_code=404,
                detail=f"No card found for user {user_id} ending in {last_four}",
            )

        bill_row = {
            "amount": round(float(extracted["total_amount_due"])),
            "month": str(extracted["statement_month"]),
            "year": str(extracted["statement_year"]),
            "card_id": cards[0]["id"],
            "user_id": user_id,
        }

        insert_res = await client.post(
            f"{SUPABASE_URL}/rest/v1/bill",
            headers={**headers, "Prefer": "return=representation"},
            json=bill_row,
        )
        if insert_res.status_code >= 300:
            raise HTTPException(status_code=502, detail=f"Bill insert error: {insert_res.text}")

        return insert_res.json()

@app.get("/")
def health():
    return {"status": "ok"}

@app.post("/parse-statement")
async def parse_statement(
    payload: StatementPayload,
    x_webhook_secret: str = Header(default=""),
):
    if x_webhook_secret != WEBHOOK_SECRET:
        raise HTTPException(status_code=401, detail="Unauthorized")

    pdf_bytes = base64.b64decode(payload.pdf_base64)
    passwords = get_candidate_passwords(payload.user_id, payload.sender)
    unlocked_bytes = unlock_pdf(pdf_bytes, passwords)
    extracted = await extract_with_gemini(unlocked_bytes)

    if not extracted.get("last_four") or extracted.get("total_amount_due") is None:
        raise HTTPException(status_code=422, detail=f"Incomplete extraction: {extracted}")

    inserted = await find_card_and_insert_bill(payload.user_id, extracted)
    return {"status": "ok", "extracted": extracted, "inserted": inserted}