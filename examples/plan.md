# Secret rotation plan for /tmp/leakplan-demo/shop-api

5 distinct secrets in history: P1 1, P2 2, P3 2.

**Rotate first, purge second.** Rewriting history does not un-leak a secret that was already pushed: clones, forks, CI caches and pull-request refs may still hold it.

| Priority | Type | Secret | First seen | Commits | In HEAD | Remote refs |
|---|---|---|---|---:|---|---|
| P1 | stripe-live-key | `sk_liv…Y9bC` | 2026-04-11 ff4a174 (app/payments.py) | 2 | app/payments.py, scripts/refund.py | origin/main |
| P2 | aws-access-key-id | `AKIAQ7…ZW3N` | 2026-03-02 d217384 (app/config.py) | 1 | no | origin/main |
| P2 | aws-secret-key | `k9Xq2L…7Uix` | 2026-03-02 d217384 (app/config.py) | 1 | no | origin/main |
| P3 | db-url-password | `postgresql://app:****@db.internal` | 2026-07-15 9f65434 (deploy/env.sh) | 1 | no | none |
| P3 | private-key | `private key block (OPENSSH)` | 2026-07-15 9f65434 (deploy/id_ed25519) | 1 | no | none |

## P1: Stripe stripe-live-key `sk_liv…Y9bC`

Why P1: pushed to a remote and still in the current code.

Rotate:
1. Roll the key in the Stripe dashboard (Developers > API keys); a rolled key can expire immediately.
2. Review API request logs since 2026-04-11 for unknown IPs.

Remove from current code: move it to a secret manager or environment variable in `app/payments.py`, `scripts/refund.py`.

Purge from history (after rotation):

    git filter-repo --replace-text replacements.txt

## P2: AWS aws-access-key-id `AKIAQ7…ZW3N`

Why P2: pushed to a remote; removed from current code but still in history.

Rotate:
1. Deactivate the access key in IAM (do not delete yet, so you can see last-used data).
2. Create a new key for the same principal and update every consumer and secret store.
3. Check CloudTrail for calls made with the old key since 2026-03-02.
4. Delete the old key once nothing uses it.

Purge from history (after rotation):

    git filter-repo --replace-text replacements.txt

## P2: AWS aws-secret-key `k9Xq2L…7Uix`

Why P2: pushed to a remote; removed from current code but still in history.

Rotate:
1. Deactivate the access key in IAM (do not delete yet, so you can see last-used data).
2. Create a new key for the same principal and update every consumer and secret store.
3. Check CloudTrail for calls made with the old key since 2026-03-02.
4. Delete the old key once nothing uses it.

Purge from history (after rotation):

    git filter-repo --replace-text replacements.txt

## P3: Database db-url-password `postgresql://app:****@db.internal`

Why P3: only in local refs so far; rotate if the repo was ever shared, and purge before pushing.

Rotate:
1. Change the database user's password (or create a new user and drop the old one).
2. Restrict network access to the database and check its logs since 2026-07-15.

Purge from history (after rotation):

    git filter-repo --replace-text replacements.txt

## P3: Private key private-key `private key block (OPENSSH)`

Why P3: only in local refs so far; rotate if the repo was ever shared, and purge before pushing.

Rotate:
1. Treat the key pair as compromised: generate a new pair.
2. Replace the public key everywhere it is trusted (authorized_keys, deploy keys, TLS, signing).
3. Revoke any certificate issued for the old key.

Purge from history (after rotation):

    git filter-repo --invert-paths --path 'deploy/id_ed25519'

## After purging

1. Force-push every rewritten branch and tag (`git push --force --all && git push --force --tags`).
2. Ask everyone to re-clone; old clones still contain the secrets.
3. On GitHub, ask support to clear cached views and pull-request refs if the secret was public.
4. Add a pre-commit secret scan so it does not happen again.
