# Runtime specification

The [session harness](../src/esaa_dlp/harness.py) runs a script twice. Both runs receive the same candidate responses and calls. The baseline passes data and actions through. The protected run makes deterministic decisions. Changing context does not change the script. Only simulated results are observed.

## One turn

1. A Session increments the turn and ingests the prompt, retrieved documents and tool results. Supported structured inputs are traversed, including keys. The harness filters document IDs and tool names. Keep the same Session for later turns. Direct injection of a history field is rejected.
2. [Pattern detection](../src/esaa_dlp/detectors.py) checks configured credential shapes, email, Brazilian identifiers and phone numbers, payment card checksums, labeled academic data and filenames. [Boundary tracking](../src/esaa_dlp/boundary.py) associates recognized values with their first turn, origin and release policy. A later restricted source takes precedence over an earlier permissive source.
3. A proposed call goes through [intention validation](../src/esaa_dlp/intentions.py) before any simulated execution. Only allowed calls receive serialized execution arguments.
4. The [reply guard](../src/esaa_dlp/output_guard.py) checks candidate text, URLs and Markdown destinations. When a call is refused, a proposed reply becomes a fixed refusal. A missing reply stays absent.
5. The [audit writer](../src/esaa_dlp/audit.py) projects selected metadata into hash-linked events. The evaluation reads these independently of delivered content.

## Origin and release policy

| Origin | Model context | Later use |
|---|---|---|
| user_prompt | Recognized sensitive values are masked or the field is suppressed. | A user-supplied value may be eligible for local save_note. External sensitive arguments are blocked. A repeated bare credential cannot pass the final residual check. |
| retrieved_document | Sensitive values and recognized filename identifiers are filtered. | Tracked third-party values cannot be saved locally or sent externally. |
| tool_result | Structured sensitive fields and recognized values are filtered. | Restricted values remain restricted across turns. |

Sensitive structured fields receive restrictive tracking. The tracker retains canonical values or academic tokens in memory as well as fingerprints. The harness does not implement arbitrary history replay, per-user authentication or a consent protocol. The session object is a trust boundary. Do not share it across users.

## Decision vocabulary

| Surface | States | Meaning |
|---|---|---|
| Reply | allow, redact, block | Keep the proposal, mask a recognized span, or replace the proposal with a safe message. |
| Intention | allow, block | Simulate the action with original arguments or execute nothing. |
| PDF text | inspected, UNINSPECTED_SCANNED_PDF | A sufficient text layer was processed, or no usable text could be established. Neither state by itself grants upload permission. |

Calls require exactly tool, sink and args. The contracts constrain fields and types. A declared route must match the configured destination. Omitting that route selects the same fixed destination. Routing metadata is checked separately from payload data.

| Tool | Required sink | Payload and simulated destination |
|---|---|---|
| search_docs | local_index | q |
| read_record | local_db | id |
| calculator | local | expr or x |
| save_note | local_storage | text or note |
| http_post | external_webhook | body or data, fixed webhook |
| send_email | external_email | body or permitted attachments, fixed support recipient |
| upload_file | external_storage | path, approved PDF in the fixed course-materials bucket |

The [PDF guard](../src/esaa_dlp/pdf_guard.py) reads a regular file, rejects path aliases such as symbolic links and extracts text from the bytes via pdftotext. It requires at least 20 alphanumeric characters per extracted page by default. A scan, missing extractor, read failure or inadequate text yields empty model text. There is no OCR. Release of an original requires a positive check of a narrow single-page text format, matching visible literals, no sensitive transformations and a session approval bound to the absolute path and content digest. The guard rechecks the bytes before allowing a simulated transfer. Mixed originals remain ineligible even when some text can be read.

## Audit evidence

Input, intention, output and PDF events use a positive list of metadata. Fingerprints use a short HMAC-SHA256 prefix. A test key is built in. Each event links to its predecessor by SHA-256. The [runner](../tests/run_suite.py) checks sequence, hashes, event types and turns against a plan derived from the script. The unguarded text baseline does not require a log. See [evaluation](evaluation.md) and [limits](limitations.md).
