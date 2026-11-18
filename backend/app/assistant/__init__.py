"""AI-assisted application security assessment.

The pieces are deliberately separate so each can be reviewed and tested:

* ``review``     — deterministic architecture profile and review focus. Runs
  with no AI configured, so the assessment area is useful without a model.
* ``validation`` — authorised, non-destructive HTTP checks with scope limits.
* ``ai_review``  — optional model-assisted design review, routed through
  OmniRoute and grounded in file paths that actually exist.
* ``store``      — persistence for assessments, items and validation audit rows.
* ``runner``     — orchestration executed by the existing worker.
"""
