"""Model Context Protocol server exposing the threat REST API operations."""

import os
from urllib.parse import urlsplit

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from defender2yara.threat_api import get_signature_details, get_raw_record, RawUnavailableError
from defender2yara.threat_api import get_threat_details
from defender2yara.threat_api import search_threats as search_threat_records

load_dotenv()


def _allowed_hosts() -> list[str]:
    domain = os.environ.get("DOMAIN", "")
    hostname = urlsplit(domain if "://" in domain else f"//{domain}").hostname
    if not hostname:
        return ["localhost", "localhost:*"]
    return [hostname, f"{hostname}:*"]


mcp = FastMCP(
    "defender2db",
    transport_security=TransportSecuritySettings(allowed_hosts=_allowed_hosts()),
)


@mcp.tool()
def search_threats(threat_name: str) -> list[dict[str, object]]:
    """Search threats by name substring (REST: GET /api/threats)."""
    query = threat_name.strip()
    if not query:
        raise ValueError("Query parameter 'threat_name' is required.")
    return search_threat_records(query)


@mcp.tool()
def get_threat(threat_id: int) -> dict[str, object]:
    """Get a threat by the local database ID returned by search_threats."""
    try:
        return get_threat_details(threat_id)
    except LookupError as error:
        raise ValueError(str(error)) from error


@mcp.tool()
def get_signature(signature_id: int) -> dict:
    """Read decoded JSON and provenance for a signature or framing record."""
    try:
        return get_signature_details(signature_id)
    except LookupError as error:
        raise ValueError(str(error)) from error


@mcp.tool()
def get_raw_signature(signature_id: int) -> dict:
    """Explicitly retrieve an exact TLV record, if raw capture was enabled."""
    try:
        return {'signature_id': signature_id, 'data_hex': get_raw_record(signature_id).hex()}
    except (LookupError, RawUnavailableError) as error:
        raise ValueError(str(error)) from error


def main() -> None:
    mcp.run(transport="stdio")


def main_http() -> None:
    mcp.settings.host = os.environ.get('MCP_HOST', '127.0.0.1')
    mcp.settings.port = int(os.environ.get('MCP_PORT', '8000'))
    mcp.run(transport='streamable-http')


if __name__ == "__main__":
    main()
