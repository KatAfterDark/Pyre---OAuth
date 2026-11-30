# Sign in with ChatGPT (Android)

Pyre's Android build can use a **ChatGPT Plus / Pro subscription** as a
provider, through the same OAuth sign-in the open-source Codex CLI uses. No
API key and no per-token billing: replies count against your plan's **Codex
usage limits** instead.

> This rides OpenAI's Codex backend (`chatgpt.com/backend-api/codex`), which is
> not a public, documented API. OpenAI can change it at any time, and using a
> subscription outside OpenAI's own apps may not be allowed by its terms. Use
> it at your own risk.

## Setting it up

1. **More → API Connections → +**.
2. Tap **Sign in with ChatGPT (Plus / Pro)**. Your browser opens on
   `auth.openai.com`.
3. Sign in. When the browser shows *Signed in to Pyre*, switch back to Pyre.
   The connection fills in on its own: name, the first model your plan offers,
   and the account card.
4. Optionally pick a **model** (Browse lists your account's live catalog) and
   a **reasoning effort**. Lower effort means faster replies and less usage.
5. **Add**. Tap the row to make it your CHAT provider, like any other.

### "Can't reach this page" after signing in?

Android sometimes pauses Pyre while the browser is in front, so the automatic
hand-off can miss. The sign-in still worked. Copy the **whole address** from
the browser's address bar (it starts with
`http://localhost:1455/auth/callback?code=…`), go back to Pyre, open
*Browser ended on a "can't reach this page" screen?* in the sign-in dialog,
paste it, and tap **Finish sign-in**. Codes expire after a few minutes, so if
it's been a while, tap **Open again** and repeat.

## What carries over, and what doesn't

| Works the same | Ignored / not available |
| --- | --- |
| Full prompt: system prompt, character card, persona, lorebooks, memory, examples, post-history and depth prompts (sent in order as developer messages) | Temperature, top-p/k, min-p, penalties, DRY, banned words |
| Image attachments / vision | Max tokens (the model decides its length) |
| Reasoning summaries in the `<think>` channel | LAN key-sync of the sign-in (each device signs in itself) |
| Creator stop sequences (enforced in Pyre) | Web/PWA and desktop sign-in |
| Structured output (`response_format` → `text.format`) | |
| Prompt post-processing modes, extra params (`verbosity`, `reasoning`, …) | |

If the backend ever insists on a single top-level `instructions` block, Pyre
retries once with your leading system prompt moved there, so you never have
to restructure character cards by hand.

## Troubleshooting

- **"ChatGPT usage limit reached… Resets in 2h 13m"**: you've hit your plan's
  Codex window. Wait it out, or switch to another provider for now.
- **"sign-in has expired or was revoked"**: edit the connection and tap **Sign
  in again**. This happens after a password change, or if you signed out of
  all sessions on chatgpt.com.
- **Duplicates**: duplicating a ChatGPT connection (to keep, say, one with
  high reasoning and one with low) is fine. Both share one session, and
  refreshes keep both in sync.
- **Model not in your plan**: **Test** checks that the model name is in your
  account's catalog.
