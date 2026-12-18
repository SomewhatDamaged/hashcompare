from urllib.parse import urlsplit, parse_qs
from workers import Response, Request
from json import load
import database
from typing import Union

with open("json_header.json") as f:
    json_header = load(f)

async def scamscore(_, request: Request) -> Response:
    url = urlsplit(request.url)
    queries = parse_qs(url.query)
    errors: list = []
    if "hash" not in queries.keys():
        errors.append('Missing \'hash\' parameter')
    if "dimensions" not in queries.keys():
        errors.append('Missing \'dimensions\' parameter')
    if errors:
        return Response(f'{{"error": {errors}}}', headers=json_header, status=400)
    dimensions: tuple[int, int] = (int(queries["dimensions"][0].split(',', 1)[0]),
                                   int(queries["dimensions"][0].split(',', 1)[1]))
    hash_from_user = queries["hash"][0]
    result, data = await compare_hashes_and_dimensions(hash_from_user, dimensions)
    return Response(
        f'{{"result": {int(result)}, "distance": {data["distance"]}, "dimensions": [{data["dimensions"][0]},{data["dimensions"][1]}]}}',
        headers=json_header, status=404 if not result else 200)


async def compare_hashes_and_dimensions(hash_from_user: str, dimensions: tuple[int, int]) -> tuple[int, dict]:
    if database.get_phash(hash_from_user):
        return 10, {"distance": 0, "dimensions": [-1, -1]}
    best_score: Union[float, int] = 0
    best_data = {"distance": -1, "dimensions": [-1, -1]}
    for datum in database.hamming_phash(hash_from_user, 10):
        dimensions_to_check: list[int] = datum["dimensions"]
        if datum["distance"] < 4:
            return 8, {"distance": datum["distance"], "dimensions": [datum["dimensions"][0], datum["dimensions"][1]]}
        hit = 1 - abs(dimensions[0] / dimensions[1] - dimensions_to_check[0] / dimensions_to_check[1])
        ham = max(10 - datum["distance"], 0)
        score = hit * ham
        if score > best_score:
            best_score = score
            best_data = datum
    return int(round(best_score)), best_data