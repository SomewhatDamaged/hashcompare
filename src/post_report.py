from workers import Response, Request, fetch
from post_special_functions import authenticate
from json import load
from datetime import datetime, timezone

with open("json_header.json") as f:
    json_header = load(f)

async def report(env, request: Request) -> Response:
    headers = dict(request.headers)
    # Check authorization
    authorized = await authenticate(env, request, "report")
    if isinstance(authorized, Response):
        return authorized
    # Checking url is present and valid
    if "url" not in headers.keys():
        return Response('{"error": "Missing \'url\' parameter"}', headers=json_header, status=400)
    url = headers["url"]
    # Downloading and checking it
    file_response = await fetch(url)
    if not file_response.ok:
        return Response(
            f'{{"error": "Could not download file from: {url}\nError status (from remote server): {file_response.status}"}}',
            headers=json_header, status=400)
    if not file_response.headers["content-type"].startswith("image/"):
        return Response(f'{{"error": "File is not type \'image/\': {file_response.headers["content-type"]}"}}',
                        headers=json_header, status=400)
    # Build file name + extension
    file_name = f'{datetime.now(timezone.utc).isoformat()}-{url.rsplit("/", 1)[1].split(".", 1)[0]}'
    extension = file_response.headers["content-type"].split("/")[1]
    # Upload to R2!
    await env.REPORTSTORAGE.put(f"api-reported/{authorized}/{file_name}.{extension}", file_response.body,
                                     block=True)
    return Response('{"result": "success"}', headers=json_header, status=200)