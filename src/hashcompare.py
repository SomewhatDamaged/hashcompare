from urllib.parse import urlparse
from workers import WorkerEntrypoint, Response, Request
import traceback
from json import dumps, loads

# Endpoints
from post_report import report
from get_hashcompare import hashcompare
from get_scamscore import scamscore

import database

json_header = {"content-type": "application/json;charset=UTF-8"}

class Default(WorkerEntrypoint):

    
    async def fetch(self, request: Request) -> Response:
        try:
            await self.init_db()
            url = urlparse(request.url)
            pathname = url.path
            pathname = pathname[3:]
            if request.method == "GET":
                if pathname.startswith("/hashcompare"):
                    return await hashcompare(self.env, request)
                elif pathname.startswith("/hashlist"):
                    return await self.hashlist(request)
                elif pathname.startswith("/scamscore"):
                    return await scamscore(self.env, request)
                elif pathname.startswith("/scam_strings_list"):
                    return await self.scam_strings_list(request)
            if request.method == "POST":
                if pathname.startswith("/report"):
                    return await report(self.env, request)
            return Response(status=404)
        except Exception:
            headers = {"content-type": "text/plain;charset=UTF-8"}
            return Response(f"Traceback: {traceback.format_exc()}", headers=headers, status=500)

    async def init_db(self):
        await database.initialize_db(self.env.KV)

    async def hashlist(self, _: Request) -> Response:
        hashes = [hash[0] for hash in database.get_all_phashes()]
        return Response(dumps(hashes), headers=json_header)

    async def scam_strings_list(self, _: Request) -> Response:
        return Response(dumps(await self.scam_strings()), headers=json_header)

    async def scam_strings(self) -> list:
        return loads(str(await self.env.KV.get("string_list")).strip())