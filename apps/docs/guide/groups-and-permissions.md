# Group Spaces & Permissions

Group Spaces let you collaborate privately with a classroom, team, study group, or family. Every Space is isolated with its own members, enabled apps, and encryption keys.

## Creating a Group Space

1. Open **Groups** (or use the **Space Switcher** in the header) and click **New Group Space**.
2. Give your Space a name.
3. Optionally choose a **Starter Template**:
   - **Blank Group** — clean slate.
   - **University Classroom** — pre-seeded `README`, syllabus/assignments folders, and live `query` views.
   - **Family Homestead** — shared home notes, checklists, and folders.
   - **Team / Study Group** — project hub, meeting notes, and task queries.

You can enable or disable individual apps (*Discussion*, *P2P Files*, *Docs*, *Group Chess*) per Space at any time from the Space settings.

## Inviting & approving members

1. As a **Steward**, generate an invite link or code in the Space's **Members** panel and share it with your group.
2. When people open the link, they submit a join request.
3. Approve members individually—or click **Approve All** to onboard a whole class or team in a single batch.

## Roles & granular permissions

Molecular gives Stewards fine-grained control over what each member can do:

- **Steward:** Full admin control over the Space (manage members, rotate keys, adjust permissions, toggle apps).
- **Member (Customizable):**
  - Starts with **Read-Only** access across enabled apps by default, or you can toggle write access per app:
    - **Discussion** (post messages)
    - **P2P Files** (share/index files)
    - **Docs** (create/edit wiki pages)
    - **Chess** (create/play games)
  - **Own files / Own docs only:** Restrict a member so they can upload their own files or edit their own pages without modifying or deleting other members' work (ideal for classrooms and student submissions).
- **Updating access:** Use the **Permissions → Update & Refresh Access** dialog on any member. Their client refreshes its permissions automatically on the next sync.
- **Revoking a member:** Removing a member immediately revokes their access and rotates the Space's encryption key for future updates.

::: details Under the hood (Technical details)
- **Batched key rotation:** `SpaceClient.addMembersBatch` rotates the epoch key once per batch rather than once per member, keeping large classroom onboarding fast.
- **Path-scoped UCAN capabilities:** `buildGroupMemberCapabilities` issues UCAN-aligned scopes such as `app:docs/read`, `app:docs/write`, or subpath-scoped `app:files/write:/by/<memberDid>` for "own files / own docs only" enforcement.
- **WebRTC scaling guardrail:** Group Spaces cap direct peer-to-peer WebRTC connections at **16 concurrent peers** (`DEFAULT_MAX_WEBRTC_PEERS = 16`) so larger groups never overload browser CPU or memory.
:::
