from urllib.parse import urlsplit, parse_qs, urlparse
from workers import WorkerEntrypoint, Response, Request, fetch
import traceback
from json import dumps, loads
from typing import Union
from datetime import datetime, UTC
import base64
from js import fetch as pyfetch

import database


class Default(WorkerEntrypoint):

    json_header = {"content-type": "application/json;charset=UTF-8"}
    async def fetch(self, request: Request) -> Response:
        try:
            url = urlparse(request.url)
            pathname = url.path
            pathname = pathname[3:]
            if request.method == "GET":
                if pathname.startswith("/hashcompare"):
                    return await self.hashcompare(request)
                elif pathname.startswith("/testhashcompare"):
                    return await self.hashcomparetest(request)
                elif pathname.startswith("/hashlist"):
                    return await self.hashlist(request)
                elif pathname.startswith("/testhashlist"):
                    return await self.hashlisttest(request)
                elif pathname.startswith("/scamscore"):
                    return await self.scamscore(request)
                elif pathname.startswith("/testscamscore"):
                    return await self.scamscoretest(request)
                elif pathname.startswith("/scam_strings_list"):
                    return await self.scam_strings_list(request)
            if request.method == "POST":
                if pathname.startswith("/report"):
                    return await self.report(request)
                if pathname.startswith("/ocr") and False: # This endpoint currently disabled.
                    return await self.ocr(request)
            return Response(status=404)
        except Exception:
            headers = {"content-type": "text/plain;charset=UTF-8"}
            return Response(f"Traceback: {traceback.format_exc()}", headers=headers, status=500)

    # POST Handlers


    async def ocr(self, request: Request) -> Response:
        authorized = await self.authenticate(request, "report")
        if isinstance(authorized, Response):
            return authorized
        headers = dict(request.headers)
        prompt = headers.get("prompt", "OCR this image. Output in JSON format. Provide a \"text\" field that contains all the recognizable text. Provide a \"score\" with the values of \"low\" \"medium\" or \"high\" showing how likely it is to be a scam")
        image_url = headers.get("image", "https://cdn.discordapp.com/attachments/472065242835320853/1560703399329005729/IMG-20260818-WA0117.jpg?ex=6ad3adce&is=6ad25c4e&hm=41628a426a2b3275893880168bf286ade4537bd082598b76a2a017d04ad71826&")
        image_response = await pyfetch(image_url)
        if not image_response.ok:
            return Response("Failed to fetch image source", headers={"content-type": "text/plain;charset=UTF-8"}, status=400)
        blob = await image_response.blob()
        array_buffer = await blob.arrayBuffer()
        python_bytes = array_buffer.to_py().tobytes()
        base64_encoded = base64.b64encode(python_bytes).decode('utf-8')
        ocr_default = {"task": "query", "question": prompt, "temperature": 0.0, "reasoning": False,
                       "image": f"data:image/png;base64,{base64_encoded}"}
        answer = await self.env.AI.run('@cf/moondream/moondream3.1-9B-A2B', ocr_default)
        return Response(answer, headers={"content-type": "text/plain;charset=UTF-8"}, status=200)

    async def report(self, request: Request) -> Response:
        headers = dict(request.headers)
        # Check authorization
        authorized = await self.authenticate(request, "report")
        if isinstance(authorized, Response):
            return authorized
        # Checking url is present and valid
        if "url" not in headers.keys():
            return Response('{"error": "Missing \'url\' parameter"}', headers=self.json_header, status=400)
        url = headers["url"]
        # Downloading and checking it
        file_response = await fetch(url)
        if not file_response.ok:
            return Response(f'{{"error": "Could not download file from: {url}\nError status (from remote server): {file_response.status}"}}', headers=self.json_header, status=400)
        if not file_response.headers["content-type"].startswith("image/"):
            return Response(f'{{"error": "File is not type \'image/\': {file_response.headers["content-type"]}"}}', headers=self.json_header, status=400)
        # Build file name + extension
        file_name = f'{datetime.now(UTC).isoformat()}-{url.rsplit("/",1)[1].split(".",1)[0]}'
        extension = file_response.headers["content-type"].split("/")[1]
        # Upload to R2!
        await self.env.REPORTSTORAGE.put(f"api-reported/{authorized}/{file_name}.{extension}", file_response.body, block=True)
        return Response('{"result": "success"}', headers=self.json_header, status=200)

    # POST Special functions

    async def authenticate(self, request: Request, endpoint_name: str) -> Union[Response,str]:
        headers = dict(request.headers)
        if "authorization" not in headers.keys():
            return Response('{"error": "Missing \'authorization\' parameter"}', headers=self.json_header, status=400)
        if not headers["authorization"].startswith("Bearer "):
            return Response('{"error": "Bad \'authorization\' parameter"}', headers=self.json_header, status=400)
        key = headers["authorization"].split(" ")[1]
        key_data = str(await self.env.KEYS.get(key)).strip()
        if not key_data.startswith("{"):
            return Response('{"error": "Invalid \'key\' parameter"}', headers=self.json_header, status=401)
        authorized_data = loads(key_data)
        if authorized_data is None:
            return Response('{"error": "Error parsing key data from KV storage"}', headers=self.json_header, status=500)
        if endpoint_name not in authorized_data["access"]:
            return Response('{"error": "You do not have access to this endpoint"}', headers=self.json_header, status=403)
        return key

    # GET Handlers

    async def hashcompare(self, request: Request) -> Response:
        url = urlsplit(request.url)
        queries = parse_qs(url.query)
        if "hash" not in queries.keys():
            return Response('{"error": "Missing \'hash\' parameter"}', headers=self.json_header, status=400)
        if "distance" in queries.keys():
            distance = int(queries["distance"][0])
        else:
            distance = 4
        hash_from_user = queries["hash"][0]
        if len(hash_from_user) != 64:
            return Response('{"error": "\'hash\' parameter must be 64 characters long"}', headers=self.json_header, status=400)
        result: bool = await self.compare_hashes(hash_from_user, distance=distance)
        return Response(f'{{"result": {str(result).lower()}}}', headers=self.json_header, status=404 if not result else 200)

    async def hashcomparetest(self, request: Request) -> Response:
        url = urlsplit(request.url)
        queries = parse_qs(url.query)
        if "hash" not in queries.keys():
            return Response('{"error": "Missing \'hash\' parameter"}', headers=self.json_header, status=400)
        if "distance" in queries.keys():
            distance = int(queries["distance"][0])
        else:
            distance = 4
        hash_from_user = queries["hash"][0]
        if len(hash_from_user) != 64:
            return Response('{"error": "\'hash\' parameter must be 64 characters long"}', headers=self.json_header, status=400)
        result, result_distance = await self.compare_hashestest(hash_from_user, distance=distance)
        return Response(f'{{"result": {str(result).lower()}, "distance": {result_distance}}}', headers=self.json_header, status=404 if not result else 200)

    async def hashlist(self, _: Request) -> Response:
        return Response(dumps(await self.hashes()), headers=self.json_header)

    async def hashlisttest(self, _: Request) -> Response:
        await database.initialize_db(self.env.KV)
        hashes = database.get_all_phashes()
        return Response(dumps(hashes), headers=self.json_header)

    async def scam_strings_list(self, _: Request) -> Response:
        return Response(dumps(await self.scam_strings()), headers=self.json_header)

    async def scamscore(self, request: Request) -> Response:
        url = urlsplit(request.url)
        queries = parse_qs(url.query)
        errors: list = []
        if "hash" not in queries.keys():
            errors.append('Missing \'hash\' parameter')
        if "dimensions" not in queries.keys():
            errors.append('Missing \'dimensions\' parameter')
        if errors:
            return Response(f'{{"error": {errors}}}', headers=self.json_header, status=400)
        dimensions: tuple[int,int] = (int(queries["dimensions"][0].split(',',1)[0]), int(queries["dimensions"][0].split(',',1)[1]))
        hash_from_user = queries["hash"][0]
        result: int = await self.compare_hashes_and_dimensions(hash_from_user, dimensions)
        return Response(f'{{"result": {int(result)}}}', headers=self.json_header, status=404 if not result else 200)

    async def compare_hashes(self, hash_from_user: str, distance: int = 4) -> bool:
        hashes = await self.hashes()
        if hash_from_user in hashes:
            return True
        for hash_to_check in hashes:
            if hamming_distance(hash_from_user, hash_to_check) <= distance:
                return True
        return False

    async def compare_hashestest(self, hash_from_user: str, distance: int = 4) -> tuple[bool, int]:
        await database.initialize_db(self.env.KV)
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

    async def scamscoretest(self, request: Request) -> Response:
        url = urlsplit(request.url)
        queries = parse_qs(url.query)
        errors: list = []
        if "hash" not in queries.keys():
            errors.append('Missing \'hash\' parameter')
        if "dimensions" not in queries.keys():
            errors.append('Missing \'dimensions\' parameter')
        if errors:
            return Response(f'{{"error": {errors}}}', headers=self.json_header, status=400)
        dimensions: tuple[int,int] = (int(queries["dimensions"][0].split(',',1)[0]), int(queries["dimensions"][0].split(',',1)[1]))
        hash_from_user = queries["hash"][0]
        result, data = await self.test_compare_hashes_and_dimensions(hash_from_user, dimensions)
        return Response(f'{{"result": {int(result)}, "distance": {data["distance"]}, "dimensions": [{data["dimensions"][0]},{data["dimensions"][1]}]}}', headers=self.json_header, status=404 if not result else 200)

    async def test_compare_hashes_and_dimensions(self, hash_from_user: str, dimensions: tuple[int, int]) -> tuple[int,dict]:
        await database.initialize_db(self.env.KV)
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

    async def compare_hashes_and_dimensions(self, hash_from_user: str, dimensions: tuple[int, int]) -> int:
        hashes = await self.hashes()
        if hash_from_user in hashes:
            return 10
        hashes_and_dimensions = await self.hashes_and_dimensions()
        best_score: Union[float, int] = 0
        for datum in hashes_and_dimensions:
            hash_to_check: str = datum["phash"]
            dimensions_to_check: list[int] = datum["dimensions"]
            if hamming_distance(hash_from_user, hash_to_check) < 4:
                return 8
            hit = 1 - abs(dimensions[0] / dimensions[1] - dimensions_to_check[0] / dimensions_to_check[1])
            ham = max(10 - hamming_distance(hash_from_user, hash_to_check), 0)
            score = hit * ham
            if score > best_score:
                best_score = score
        return int(round(best_score))

    async def hashes(self) -> list:
        return loads(str(await self.env.KV.get("phashes")).strip())

    async def scam_strings(self) -> list:
        return loads(str(await self.env.KV.get("string_list")).strip())

    async def hashes_and_dimensions(self) -> list[dict]:
        return loads(str(await self.env.KV.get("phashes_and_dimensions")).strip())


def hamming_distance(s1: str, s2: str) -> int:
    assert len(s1) == len(s2)
    return bin(int(s1, 16) ^ int(s2, 16)).count("1")