"""Host-based endpoint defense for Windows: process/network/persistence detection, download guard, posture audit.

Defensive and read-only by default. Nothing here changes system settings, kills processes or deletes files
unless the user passes an explicit flag (quarantine) or runs a generated script themselves (harden).
"""
ALERT = 60   # score at or above this is an alert
REVIEW = 40  # score at or above this is worth a human look
