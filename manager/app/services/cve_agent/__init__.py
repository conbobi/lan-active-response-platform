"""CVE lookup agent: preloaded public CVE/KEV data, read-only tools, bounded agent loop.

Everything here sits behind ``settings.AI_CVE_AGENT_ENABLED`` (default off). Data fetched from the web is stored
and returned as data; it is never executed and never treated as an instruction.
"""
