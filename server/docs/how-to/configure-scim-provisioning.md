# How to configure SCIM provisioning

Let your identity provider (Okta, Microsoft Entra ID, …) **provision and
deprovision users** into an OpenCTEM tenant over SCIM 2.0. Deactivation in the IdP
suspends the OpenCTEM membership **immediately** (0-second offboarding).
Architecture: [scim-provisioning.md](../architecture/scim-provisioning.md).

> Roles: listing SCIM tokens and editing group mappings needs the **admin** or
> **owner** team role; minting and revoking a token is **owner only** (a token
> can create, suspend and re-role every member). Mapping a group **to `admin`**
> (or changing or removing such a mapping) is **owner only** too.

## 1. Generate a SCIM token

**Settings → People and access → Directory sync (SCIM)** (`/settings/scim`)
**→ Generate token** (owner, with step-up):

- Give it a **Name** (e.g. "Okta production"), choose **Expires after** (30, 90,
  180 or 365 days) and click **Generate**.
- The full token (`oct_scim_…`) is shown **once** in the reveal dialog — copy it
  now and store it securely. It cannot be shown again (generate a new one if lost).

Tokens are stored as a peppered HMAC, never in plaintext. Every token expires:
**Rotate** on its row (owner, step-up) shows a replacement once and keeps the old
value working for 24 hours. **Revoke** cuts the IdP's access immediately.

## 2. Point your IdP at the SCIM endpoint

From the **SCIM endpoint** card, copy the base URL. It is the web app's own
origin (`APP_URL`); the gateway routes `/scim/v2` to the API:

```
<your-origin>/scim/v2
```

For Microsoft Entra ID, use `<your-origin>/scim/v2?aadOptscim062020` as the
**Tenant URL**: the flag makes Entra send `active` as a boolean, which the
deactivation PATCH needs.

In the IdP's SCIM provisioning config, set:

- **Base URL:** `<your-origin>/scim/v2`
- **Auth:** HTTP bearer — `Authorization: Bearer oct_scim_…`

The tenant is derived from the token, so **one token = one tenant** (cross-tenant
provisioning is impossible by construction). Supported: Users (`GET/POST/PUT/
PATCH/DELETE /Users`) and Groups (`/Groups`), plus discovery
(`ServiceProviderConfig`, `ResourceTypes`, `Schemas`). PATCH accepts both Okta and
Azure AD member-op styles.

## 3. Provision users (and, optionally, roles via groups)

- **Push users** from the IdP. A new user is created passwordless and added as an
  active tenant member with role **`viewer`** by default (least privilege: no
  data until a team includes them). Re-pushing an existing active member is
  idempotent.
- **Deactivate** (IdP `active:false` / DELETE) → the membership is suspended and
  all sessions + permission cache are cleared immediately. Reactivate to restore.
- **Group → role mapping:** a pushed group whose `displayName` is `member` or
  `viewer` (case-insensitive) maps its members to that role; effective role =
  the highest matched. A group grants **`admin` only through a mapping the
  owner configured** (a group named "admin" is not enough). `owner` is **never**
  assignable via SCIM.

> **Group→role mapping.** Settings > Directory sync (SCIM) > **Group roles**
> lists the custom mappings (e.g. an IdP group `Acme-OpenCTEM-Admins` →
> `admin`). Add, change or remove a group and save; saving asks for a recent
> second factor and re-applies the roles of every current group member. Only
> the owner can add, change or remove an `admin` mapping (the rows are locked
> for an administrator). The same list is `GET`/`PUT
> /api/v1/scim-tokens/group-mappings` with
> `{"mappings":{"Acme-OpenCTEM-Admins":"admin"}}`. Without a mapped group nothing
> is raised (people stay `viewer`). A person who leaves the group that gave
> their role (removed from it, or the group is deleted or renamed), and is in
> no other role group, falls back to `viewer`; a role given by hand stays
> unless it is the same as the one the group gives. An administrator who leaves the group mapped to `admin` (and is in no other
> role group) becomes `viewer`, not `member`. The audit entry of that role
> change (`member.role_changed`, one entry, with the old and the new role) also
> names the group that was left in its metadata (`scim_group_left`) and in its
> message. The name comes from the identity provider, so it is cleaned and cut
> to 100 characters. A role change that no group departure caused names no
> group.
> Deleting a role group in the directory, or renaming it to a name that gives no
> role, lowers everybody in it who is in no other role group: each of them falls
> back to `viewer` and gets their own audit entry.

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| IdP gets 401 | Token revoked, expired or wrong — check its status in the tokens table; rotate it, or generate a new one if lost (one-time reveal). |
| IdP gets `503` with `Retry-After` | A platform administrator locked the sign-in of the organization; provisioning pauses until it is unlocked. The IdP tries again by itself. Nothing is lost if it does; otherwise start a full sync after unlocking. |
| New users all land as `viewer` | Expected unless a group→role mapping applies (Group roles, above). |
| Can't set someone as owner via IdP | By design — `owner` is never SCIM-assignable. |
| Admin group members are not promoted | The admin mapping was not saved by the owner (or predates migration `000911`). Have the owner `PUT` the mappings again. |
| `403` saving group mappings | Only the owner can add, change or remove a mapping to `admin`. |
| An administrator was not demoted when removed from the IdP group | By design until the owner configures an admin mapping: SCIM does not demote hand-appointed administrators. |
| Deprovisioned user still "in" | Deactivation suspends the tenant membership (immediate) but retains the global user record; that's expected. |
| PATCH returns `invalidPath` | The IdP sent an unsupported PATCH path. On users only `active` is supported: remove other attribute mappings in the IdP. Entra without `?aadOptscim062020` sends `active` as text, which is refused too. |

> SCIM provisioning is separate from SSO sign-in, which a platform administrator
> sets up in the platform console (Organizations → the organization → Single
> sign-on). For Entra ID (SAML or OIDC) see [configure-entraid.md](./configure-entraid.md).
