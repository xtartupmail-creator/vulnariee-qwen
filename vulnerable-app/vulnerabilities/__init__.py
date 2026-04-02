# Vulnerabilities package for VulnerableApp

from .sqli import sqli_bp
from .nosqli import nosqli_bp
from .xss import xss_bp
from .cmdi import cmdi_bp
from .ldapi import ldap_bp
from .xpathi import xpath_bp

__all__ = ['sqli_bp', 'nosqli_bp', 'xss_bp', 'cmdi_bp', 'ldap_bp', 'xpath_bp']
