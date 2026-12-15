"""cloudsentinel reach: what one AWS identity can do, asked for by agentscan.

JSON in on stdin, JSON out on stdout, messages on stderr, nothing written to disk. Every AWS call goes through one
hook that stops anything not on the call list, and only the audit profile the person named is ever used.
"""
