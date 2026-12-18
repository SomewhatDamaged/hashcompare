from urllib.parse import urlparse
from workers import WorkerEntrypoint, Response, Request
import traceback

# Endpoints
from post_report import report
from get_hashcompare import hashcompare
from get_scamscore import scamscore
from get_misc import scam_strings_list, hashlist

import database

json_header = {"content-type": "application/json;charset=UTF-8"}

class Default(WorkerEntrypoint):

    
    async def fetch(self, request: Request) -> Response:
        try:
            await database.initialize_db(self.env.KV)
            url = urlparse(request.url)
            pathname = url.path
            pathname = pathname[3:]
            if request.method == "GET":
                if pathname.startswith("/hashcompare"):
                    return await hashcompare(self.env, request)
                elif pathname.startswith("/hashlist"):
                    return await hashlist(self.env, request)
                elif pathname.startswith("/scamscore"):
                    return await scamscore(self.env, request)
                elif pathname.startswith("/scam_strings_list"):
                    return await scam_strings_list(self.env, request)
            if request.method == "POST":
                if pathname.startswith("/report"):
                    return await report(self.env, request)
            return Response(status=404)
        except Exception:
            headers = {"content-type": "text/plain;charset=UTF-8"}
            return Response(f"Traceback: {traceback.format_exc()}", headers=headers, status=500)