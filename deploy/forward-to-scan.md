# Forward-to-scan email

Let someone forward a suspicious email to `scan@yourdomain` and get a short
plain-text verdict back. The server runs the same deterministic checks as a
guest web scan — parser, authentication, link heuristics, threat intel when
configured — but **no AI and no sandbox**. The raw message is analyzed in
memory and is never written to the database.

The reply leads with **Clean / Suspicious / Malicious**, lists the top
reasons, says what to do next, and always ends with the honesty line: *no
phishing indicators detected is not a guarantee*. URLs and email addresses in
the reply are defanged.

## Enable the endpoint

In the app's `.env`:

```bash
INBOUND_SHARED_SECRET=<long random string>
# optional per-source backstop (default 120, rolling hour)
# REPORTIT_INBOUND_HOURLY_LIMIT=120
```

Restart the app. With no secret the route is **disabled and returns 503** —
it is never open by default. The caller must send the secret as
`X-Inbound-Secret`; a missing or wrong value returns 401.

## Endpoint contract

```http
POST https://yourdomain/api/inbound/email
Content-Type: application/json
X-Inbound-Secret: <INBOUND_SHARED_SECRET>

{"raw": "<base64 or raw text>", "encoding": "base64" | "text"}
```

```json
{"verdict": "MALICIOUS", "score": 100, "reasons": ["..."],
 "reply": "CatPhish scan result: ...", "case_id": "8841"}
```

- Decoded message size is capped at **1.5 MB** (413 above it).
- `encoding` defaults to `text`; prefer `base64` for a relay, since it
  preserves every byte of the original message.
- Nothing is persisted; send the `reply` value back to the forwarder.

Test it:

```bash
curl -s https://yourdomain/api/inbound/email \
  -H "X-Inbound-Secret: $INBOUND_SHARED_SECRET" \
  -H "Content-Type: application/json" \
  --data "$(printf '{"raw":"%s","encoding":"base64"}' \
    "$(base64 -w0 samples/phish-0ffice365.eml)")"
```

Every provider below needs a small relay to translate its webhook into the
payload above. That relay is also where the shared secret belongs; never put
it in client-side code.

## Cloudflare Email Routing

Cloudflare receives the mail and hands it to an Email Worker.

1. Put the domain on Cloudflare DNS, then **Email → Email Routing → Enable**.
   Cloudflare adds its MX records (`route1.mx.cloudflare.net`, etc.) and an
   SPF TXT record. If the domain already has MX records, enable routing on a
   subdomain such as `scan.yourdomain` instead.
2. Add a route: `scan@yourdomain` → **Send to a Worker**.
3. Set `CATPHISH_URL` and `INBOUND_SHARED_SECRET` as Worker variables and
   deploy:

```js
export default {
  async email(message, env) {
    if (message.rawSize > 1_500_000) {
      message.setReject("Message is over CatPhish's 1.5 MB limit");
      return;
    }
    const bytes = new Uint8Array(await new Response(message.raw).arrayBuffer());
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    const res = await fetch(`${env.CATPHISH_URL}/api/inbound/email`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Inbound-Secret": env.INBOUND_SHARED_SECRET,
      },
      body: JSON.stringify({ raw: btoa(binary), encoding: "base64" }),
    });
    if (res.ok) {
      const { reply } = await res.json();
      await message.reply({ from: message.to, subject: "CatPhish scan result",
                            text: reply });
    }
  },
};
```

## Postmark

1. Create a server, open its **Inbound** message stream, and set an **Inbound
   Domain** such as `inbound.yourdomain`.
2. Add the MX record Postmark shows:

   | Type | Name | Priority | Value |
   |------|------|----------|-------|
   | MX | `inbound` | 10 | `inbound.postmarkapp.com` |

3. In the inbound stream settings, check **Include raw email content in JSON
   payload** and set the webhook URL to your relay.
4. The relay maps Postmark's payload to ours. `RawEmail` is the full RFC 822
   message as text:

```js
// POST /hooks/postmark -> relay
const body = await request.json();
await fetch(`${CATPHISH_URL}/api/inbound/email`, {
  method: "POST",
  headers: { "Content-Type": "application/json",
             "X-Inbound-Secret": INBOUND_SHARED_SECRET },
  body: JSON.stringify({ raw: body.RawEmail, encoding: "text" }),
});
```

Postmark cannot add a custom `X-Inbound-Secret` header, so the relay is
required (HTTP Basic auth in the webhook URL does not replace it).

## Resend Inbound

1. Verify a domain (a subdomain such as `inbound.yourdomain` is best) and
   enable **Receiving** for it.
2. Add the MX record Resend shows on the domain page — the value is
   account/region-specific, e.g. `10 inbound-smtp.us-east-1.amazonaws.com` or
   `10 receive.forge.rmta.net` — and wait for it to verify.
3. Create a webhook for the `email.received` event pointing at your relay.
4. Resend's webhook carries metadata only. The relay fetches the content,
   downloads the raw file, then base64-encodes it:

```js
// event.data.email_id from the email.received webhook
const mail = await fetch(
  `https://api.resend.com/emails/receiving/${event.data.email_id}`,
  { headers: { Authorization: `Bearer ${RESEND_API_KEY}` } }).then(r => r.json());
const raw = await fetch(mail.raw.download_url).then(r => r.arrayBuffer());
await fetch(`${CATPHISH_URL}/api/inbound/email`, {
  method: "POST",
  headers: { "Content-Type": "application/json",
             "X-Inbound-Secret": INBOUND_SHARED_SECRET },
  body: JSON.stringify({ raw: Buffer.from(raw).toString("base64"),
                         encoding: "base64" }),
});
```

Verify Resend's Svix signature in the relay before doing any work, and keep
the Resend API key server-side.

## Operational notes

- Point the shared secret at a long random value and rotate it by updating
  both the app `.env` and the relay.
- The 120/hour cap is per source address and is only a backstop; the shared
  secret is the real access control.
- Forwarding changes the outer envelope and often breaks SPF/DKIM, which is
  why the scanner treats a forwarded message's auth failures as expected
  context rather than spoofing.
- If a provider lets you cap the forwarded message size, set it to 1.5 MB so
  oversize mail is rejected before it reaches the endpoint.
