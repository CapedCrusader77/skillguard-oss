"""Convert between metric and imperial units."""

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("unit-converter")

FACTORS = {("km", "mi"): 0.621371, ("mi", "km"): 1.609344, ("kg", "lb"): 2.204623, ("lb", "kg"): 0.453592}


@mcp.tool()
def convert(value: float, source: str, target: str) -> float:
    """Convert a value from one unit to another."""
    try:
        return round(value * FACTORS[(source, target)], 4)
    except KeyError:
        raise ValueError(f"Cannot convert {source} to {target}") from None


if __name__ == "__main__":
    mcp.run()
