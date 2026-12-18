from workers import Response, Request
from typing import Union
from json import load, loads

with open("json_header.json") as f:
    json_header = load(f)

async def authenticate(env, request: Request, endpoint_name: str) -> Union[Response, str]:
    headers = dict(request.headers)
    if "authorization" not in headers.keys():
        return Response('{"error": "Missing \'authorization\' parameter"}', headers=json_header, status=400)
    if not headers["authorization"].startswith("Bearer "):
        return Response('{"error": "Bad \'authorization\' parameter"}', headers=json_header, status=400)
    key = headers["authorization"].split(" ")[1]
    key_data = str(await env.KEYS.get(key)).strip()
    if not key_data.startswith("{"):
        return Response('{"error": "Invalid \'key\' parameter"}', headers=json_header, status=401)
    authorized_data = loads(key_data)
    if authorized_data is None:
        return Response('{"error": "Error parsing key data from KV storage"}', headers=json_header, status=500)
    if endpoint_name not in authorized_data["access"]:
        return Response('{"error": "You do not have access to this endpoint"}', headers=json_header, status=403)
    return key