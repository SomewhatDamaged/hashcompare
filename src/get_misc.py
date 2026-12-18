from workers import Response, Request
import database
from json import dumps, loads

json_header = {"content-type": "application/json;charset=UTF-8"}


async def hashlist(env, _: Request) -> Response:
    hashes = [hash[0] for hash in database.get_all_phashes()]
    return Response(dumps(hashes), headers=json_header)


async def scam_strings_list(env, _: Request) -> Response:
    return Response(dumps(await scam_strings(env)), headers=json_header)


async def scam_strings(env) -> list:
    return loads(str(await env.KV.get("string_list")).strip())