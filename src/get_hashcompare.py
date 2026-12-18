from urllib.parse import urlsplit, parse_qs
from workers import Response, Request
from json import load
import database

with open("json_header.json") as f:
    json_header = load(f)

async def hashcompare(_, request: Request) -> Response:
    url = urlsplit(request.url)
    queries = parse_qs(url.query)
    if "hash" not in queries.keys():
        return Response('{"error": "Missing \'hash\' parameter"}', headers=json_header, status=400)
    if "distance" in queries.keys():
        distance = int(queries["distance"][0])
    else:
        distance = 4
    hash_from_user = queries["hash"][0]
    if len(hash_from_user) != 64:
        return Response('{"error": "\'hash\' parameter must be 64 characters long"}', headers=json_header, status=400)
    result, result_distance = await compare_hashes(hash_from_user, distance=distance)
    return Response(f'{{"result": {str(result).lower()}, "distance": {result_distance}}}', headers=json_header,
                    status=404 if not result else 200)


async def compare_hashes(hash_from_user: str, distance: int = 4) -> tuple[bool, int]:
    if database.get_phash(hash_from_user):
        return True, 0
    data = database.hamming_phash(hash_from_user, distance)
    shortest_distance = distance + 1
    for datum in data:
        if datum["distance"] < shortest_distance:
            shortest_distance = datum["distance"]
    if database.hamming_phash(hash_from_user, distance):
        return True, shortest_distance
    return False, -1