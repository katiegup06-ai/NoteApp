# Class 12 - NotesApp Secrets and Least Privilege

**Katie**

## Findings

I used Git history to find three old secrets in `web/config.py`: the PostgreSQL password, the JWT signing secret, and the Flask session key. Before the fix, the old database password still appeared on four lines across `docker-compose.yml`, `web/Dockerfile`, and `web/app.py`.

## Changes

- Rotated the three secrets and stored the new values in a local `.env` file ignored by Git. Docker Compose passes the values to the app through environment variables.
- Updated the password for the PostgreSQL role `notesapp` and removed the hardcoded credential defaults from `web/app.py`.
- Changed the web image to run as the non-root user `notesapp`. The image no longer creates the plaintext configuration or the sample database backup.
- Removed the Docker socket and project-directory mounts from the web service.

## Verification

| Check | Result | Screenshot |
| --- | --- | --- |
| Old database password | PostgreSQL rejected it with `password authentication failed`. | [Old password rejected](old-password-rejected.png) |
| Web container user | `docker compose exec web id` returned `uid=999(notesapp)`. | [Non-root user](non-root-user.png) |
| Student grade access | Alice could open the **My grades** page and see her grades. | [Student grades](student-grades.png) |
| Teacher grade record | The teacher page displayed Dave's Physics grade of 100.0 with the comment `perfect`. | [Teacher grade](teacher-grade.png) |
| Admin diagnostics | A ping to `127.0.0.1` received one reply with 0% packet loss. | [Admin ping](admin-ping.png) |

The application log at `/var/log/notesapp/app.log` was owned by `notesapp:notesapp` and had permissions `0640` (`-rw-r-----`).
