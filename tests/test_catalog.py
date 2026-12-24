import unittest
from unittest.mock import AsyncMock, patch

import httpx
from nearai_inference_sdk import DEFAULT_NEAR_AI_CLOUD_BASE_URL

from verifier.collect import collect, discover_models, select_models
from verifier.report import GATEWAY, render, result, validate

REVISION = "a" * 40


def entry(model, owner="nearai"):
    return {"id": model, "owned_by": owner}


class CatalogTests(unittest.IsolatedAsyncioTestCase):
    async def test_discovery_retries_and_keeps_only_distinct_near_models(self):
        entries = [
            entry("test/z"),
            entry("test/a", "external"),
            entry("test/b", "attested 3p"),
            entry("test/B"),
            entry("test/z"),
        ]
        url = f"{DEFAULT_NEAR_AI_CLOUD_BASE_URL}/models"
        request = httpx.Request("GET", url)
        responses = [
            httpx.Response(503, request=request),
            httpx.Response(200, request=request, json={"data": entries}),
        ]
        with (
            patch("httpx.AsyncClient.get", side_effect=responses) as get,
            patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock),
        ):
            models = await discover_models()

        self.assertEqual(models, ["test/B", "test/z"])
        self.assertEqual(get.await_count, 2)
        self.assertEqual(get.await_args.args, (url,))

    def test_no_matching_models(self):
        self.assertEqual(select_models({"data": [entry("test/a", "external")]}), [])

    def test_incomplete_catalog_is_rejected(self):
        for catalog in [
            {},
            {"data": None},
            {"data": [entry("test/a")], "has_more": True},
            {"data": [{"id": "test/a"}]},
            {"data": [entry("test/a", "")]},
            {"data": [entry(None)]},
            {"data": [entry(GATEWAY)]},
            {"data": [entry("test/a|b")]},
            {"data": [entry("test/a\nb")]},
        ]:
            with (
                self.subTest(catalog=catalog),
                self.assertRaises((TypeError, ValueError)),
            ):
                select_models(catalog)

    async def test_discovery_errors_keep_gateway_and_report_incomplete_coverage(self):
        for error, code in [
            (TimeoutError(), "unavailable"),
            (httpx.ConnectError("unavailable"), "unavailable"),
            (ValueError(), "invalid_catalog"),
            (None, "no_models"),
        ]:
            with (
                self.subTest(code=code),
                patch(
                    "verifier.collect.discover_models",
                    side_effect=error,
                    return_value=[],
                ),
                patch(
                    "verifier.collect.check_target",
                    return_value=result(GATEWAY, ["verified"], cpu_tees=["tdx"]),
                ) as check,
            ):
                report = await collect(REVISION)

                check.assert_awaited_once()
                self.assertEqual(check.await_args.args[1], GATEWAY)
                self.assertEqual(report["catalog"]["error"], code)
                self.assertEqual(report["summary"]["status"], "Inconclusive")
                self.assertEqual(report["summary"]["inconclusive_checks"], 1)
                self.assertEqual(report["summary"]["models"], 0)
                self.assertIn("Inconclusive", render(report)["report.md"])
                self.assertEqual(validate(report, REVISION), report)
