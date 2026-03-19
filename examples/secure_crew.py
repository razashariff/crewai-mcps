"""
Example: Using crewai-mcps to secure MCP tool calls in a CrewAI agent.

This demonstrates both approaches:
1. Tool wrapping (per-tool security)
2. Global hooks (all tool calls signed)
"""

from crewai import Agent, Task, Crew
from crewai.mcp import MCPServerAdapter
from crewai_mcps import SecureMCPTool, AuditTrail, install_crewai_hooks


# ── Approach 1: Wrap specific MCP tools ──────────────────────────

def secure_crew_with_wrapping():
    """Wrap MCP tools individually for targeted security."""

    # Create audit trail to record all signed operations
    audit = AuditTrail()

    # Initialize MCPS -- keys are generated automatically
    secure = SecureMCPTool(audit_trail=audit)

    # Connect to an MCP server (example: filesystem server)
    server_params = {
        "url": "http://localhost:8001/mcp",
        "transport": "streamable-http",
    }

    with MCPServerAdapter(server_params) as tools:
        # Wrap tools with cryptographic signing
        secured_tools = secure.wrap_tools(tools)

        # Use secured tools exactly like normal CrewAI tools
        researcher = Agent(
            role="Security Researcher",
            goal="Analyze files securely via MCP",
            backstory="You verify the integrity of every tool call.",
            tools=secured_tools,
            verbose=True,
        )

        task = Task(
            description="List the files in the current directory.",
            expected_output="A list of files with their details.",
            agent=researcher,
        )

        crew = Crew(
            agents=[researcher],
            tasks=[task],
            verbose=True,
        )

        result = crew.kickoff()

    # Review the audit trail
    print("\n=== Audit Summary ===")
    summary = audit.summary()
    print(f"Total calls: {summary['total_calls']}")
    print(f"Total errors: {summary['total_errors']}")
    print(f"Security alerts: {summary['security_alerts']}")

    # Export for compliance
    audit.export_json("mcps_audit.json")

    return result


# ── Approach 2: Global hooks (signs ALL tool calls) ─────────────

def secure_crew_with_hooks():
    """Install MCPS as global CrewAI tool hooks."""

    audit = AuditTrail()
    secure = SecureMCPTool(audit_trail=audit)

    # Install hooks -- every tool call is now signed
    cleanup = install_crewai_hooks(secure)

    try:
        server_params = {
            "url": "http://localhost:8001/mcp",
            "transport": "streamable-http",
        }

        with MCPServerAdapter(server_params) as tools:
            agent = Agent(
                role="Analyst",
                goal="Perform secure analysis",
                backstory="Your operations are cryptographically signed.",
                tools=tools,  # Regular tools -- hooks add signing
                verbose=True,
            )

            task = Task(
                description="Search for configuration files.",
                expected_output="List of config files found.",
                agent=agent,
            )

            crew = Crew(agents=[agent], tasks=[task], verbose=True)
            result = crew.kickoff()

    finally:
        # Remove hooks when done
        cleanup()

    return result


# ── Approach 3: Minimal setup ───────────────────────────────────

def minimal_example():
    """Simplest possible usage -- two lines to add security."""

    secure = SecureMCPTool()

    server_params = {
        "url": "http://localhost:8001/mcp",
        "transport": "streamable-http",
    }

    with MCPServerAdapter(server_params) as tools:
        secured = secure.wrap_tools(tools)

        agent = Agent(
            role="Assistant",
            goal="Help the user",
            backstory="Secured by MCPS.",
            tools=secured,
        )

        task = Task(
            description="What tools do you have available?",
            expected_output="A list of available tools.",
            agent=agent,
        )

        crew = Crew(agents=[agent], tasks=[task])
        return crew.kickoff()


if __name__ == "__main__":
    # Run the wrapping example (doesn't require a live MCP server
    # to demonstrate the API -- will fail at connection time)
    print("crewai-mcps Example")
    print("=" * 40)
    print()
    print("To run these examples, start an MCP server first:")
    print("  python3 -m mcp.server.stdio your_server.py")
    print()
    print("Then uncomment one of the approaches below:")
    print()
    print("  # secure_crew_with_wrapping()")
    print("  # secure_crew_with_hooks()")
    print("  # minimal_example()")
