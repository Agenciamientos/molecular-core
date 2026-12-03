# Use Case: Classroom & Study Group

Ideal for university courses, workshops, reading groups, and student cohorts that need a shared syllabus, collaborative notes, and large reading/media file sharing without institutional LMS lock-in or cloud storage limits.

## Recommended setup

1. **Create a Group Space with the *University Classroom* template ([Guide](/guide/groups-and-permissions)):**
   - Molecular automatically seeds a course `README`, organized folders, tags, and working `query` views (e.g., assignment tables and checklists).
2. **Onboard students in one batch:**
   - Share the Space invite link on day one of class.
   - Open **Members** and click **Approve All** to admit the whole class at once.
3. **Configure classroom-safe permissions:**
   - Keep instructors/TAs as **Stewards**.
   - Give students **Read-Only** access to core syllabus docs, or enable **Own docs only / Own files only** so students can submit their own assignments and notes without accidentally editing or deleting classmates' work.
4. **Distribute slides, readings, and datasets via P2P Files ([Guide](/guide/p2p-files)):**
   - Add course PDFs, slide decks, or datasets to **P2P Files**.
   - As students fetch the files during class or study sessions, their browsers automatically help seed them to the rest of the cohort.
5. **Run discussions and collaborative notes:**
   - Use **Discussion** for class Q&A and announcements.
   - Use **Docs** with `[[WikiLinks]]` for shared reading notes, glossaries, and project wikis.

::: details Under the hood (Scaling notes for classrooms)
- **Batched onboarding:** `Approve All` rotates the Space epoch key once for the entire batch rather than once per student.
- **Browser protection:** Direct WebRTC peer connections are capped at 16 concurrent peers per browser so a 40-person classroom won't slow down student laptops.
- **Subpath enforcement:** "Own files / own docs only" restricts writes to `/by/<memberDid>`, enforced both locally and by the sync relay.
:::
