# Reporting a security problem

Please do not open a public issue. Use **Security → Report a vulnerability** on
this repository to send a private report, with the version (`driftkey --version`)
and the steps that show the problem.

Driftkey reads data from hosts that may be compromised, so problems of most
interest are: a scanned host getting anything to run or be changed on the
analyst's computer or on another host; text from a host steering the AI into
calling a threat harmless; secrets leaving the computer despite masking; and
anything that reaches the dashboard or MCP server without its token.

Only the latest release gets fixes.
