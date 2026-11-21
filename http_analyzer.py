
def analyze_http_payload(payload):
    """
    Analyze an HTTP request stored inside a TCP payload.

    Returns:
        dict: HTTP request information, or None if payload is not HTTP.
    """

    # 1. Convert bytes to string
    try:
        text = payload.decode("utf-8", errors="replace")
    except (AttributeError, UnicodeDecodeError):
        return None

    # 2. Split payload into lines
    lines = text.split("\r\n")

    if not lines:
        return None

    # 3. Analyze the HTTP request line
    request_line = lines[0].split()

    if len(request_line) != 3:
        return None

    method, path, version = request_line

    # 4. Check HTTP method
    allowed_methods = {
        "GET", "POST", "PUT", "DELETE",
        "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"
    }

    if method not in allowed_methods:
        return None

    # 5. Check HTTP version
    if not version.startswith("HTTP/"):
        return None

    # 6. Extract Host header
    host = None
    user_agent = None

    for line in lines[1:]:
        if not line:
            # Blank line = end of the headers
            break

        if ":" not in line:
            continue

        header_name, header_value = line.split(":", 1)

        header_name = header_name.strip().lower()

        if header_name == "host" and host is None:
            host = header_value.strip()

        elif header_name == "user-agent" and user_agent is None:
            user_agent = header_value.strip()

    return {
        "method": method,
        "path": path,
        "version": version,
        "host": host,
        "user_agent": user_agent
    }
