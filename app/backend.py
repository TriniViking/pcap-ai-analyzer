"""Compatibility shim re-exporting the new backend package symbols.

The backend implementation has been split into `app.backend.*` modules; this
file keeps the original import path working by re-exporting the package
contents.
"""
from .backend import *  # re-export package symbols for backwards compatibility

