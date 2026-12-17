import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screenSelfHostedOrigin, allowedInternalOrigin } from "@/server/lib/selfHostedOrigin";
import { SelfHostedAddressRejectedError } from "@/server/lib/analyticsApiErrors";

vi.mock("cloudflare:workers", () => ({ env: {} }));

const fetchMock = vi.fn<typeof fetch>();
vi.stubGlobal("fetch", fetchMock);

/** A DNS-over-HTTPS answer for one record type. */
function dnsAnswer(status: number, answers: { type: number; data: string }[]) {
  return Response.json({ Status: status, Answer: answers });
}

// The address is user-supplied and the API key rides along as a header, so
// every self-hosted host passes the SSRF screen and must be https.
describe("screenSelfHostedOrigin", () => {
  it.each([
    "https://127.0.0.1",
    "https://10.0.0.5:8000",
    "https://localhost",
    "http://93.184.216.34",
  ])("refuses %s", async (host) => {
    await expect(
      screenSelfHostedOrigin(host, "PostHog"),
    ).rejects.toBeInstanceOf(SelfHostedAddressRejectedError);
  });

  it("keeps a public https origin and drops any path", async () => {
    await expect(
      screenSelfHostedOrigin(" https://93.184.216.34/project/1/ ", "PostHog"),
    ).resolves.toBe("https://93.184.216.34");
  });

  describe("for a host name", () => {
    beforeEach(() => {
      fetchMock.mockImplementation((input) =>
        Promise.resolve(
          typeof input === "string" && input.endsWith("type=AAAA")
            ? dnsAnswer(0, [])
            : dnsAnswer(0, [{ type: 1, data: "93.184.216.34" }]),
        ),
      );
    });

    it("keeps a host that resolves only to public addresses", async () => {
      await expect(
        screenSelfHostedOrigin("https://posthog.example.com", "PostHog"),
      ).resolves.toBe("https://posthog.example.com");
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it.each([
      { Status: 3 },
      { Status: 0, TC: true },
      { Status: 0, Answer: [{ type: 28, data: "invalid" }] },
      { Status: 0, Answer: [{ type: 28, data: "fd00::1" }] },
      { Status: 0, Answer: [{ type: 28, data: "0:0:0:0:0:0:0:1" }] },
    ])(
      "refuses an unsafe AAAA response even with a public A record: %j",
      async (body) => {
        fetchMock.mockImplementation(async (input) =>
          typeof input === "string" && input.endsWith("type=AAAA")
            ? Response.json(body)
            : dnsAnswer(0, [{ type: 1, data: "93.184.216.34" }]),
        );
        await expect(
          screenSelfHostedOrigin("https://posthog.example.com", "PostHog"),
        ).rejects.toBeInstanceOf(SelfHostedAddressRejectedError);
      },
    );

    it.each([
      [
        "resolves to a private address",
        () => Promise.resolve(dnsAnswer(0, [{ type: 1, data: "10.0.0.5" }])),
      ],
      ["has no address", () => Promise.resolve(dnsAnswer(0, []))],
      [
        "can't be looked up",
        () => Promise.reject(new TypeError("DNS over HTTPS unreachable")),
      ],
      ["gets a DNS server failure", () => Promise.resolve(dnsAnswer(2, []))],
    ])("refuses a host that %s", async (_case, answer) => {
      fetchMock.mockImplementation(answer);
      await expect(
        screenSelfHostedOrigin("https://posthog.example.com", "PostHog"),
      ).rejects.toBeInstanceOf(SelfHostedAddressRejectedError);
    });
  });
});

const INTERNAL = "http://umami:3000";

describe("allowedInternalOrigin", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("returns the allowlisted origin on an exact match", async () => {
    vi.stubEnv("UMAMI_INTERNAL_ORIGINS", INTERNAL);
    await expect(allowedInternalOrigin(INTERNAL, "Umami")).resolves.toBe(INTERNAL);
    await expect(allowedInternalOrigin(`${INTERNAL}/`, "Umami")).resolves.toBe(INTERNAL);
  });

  it("supports a comma-separated allowlist", async () => {
    vi.stubEnv("UMAMI_INTERNAL_ORIGINS", `${INTERNAL},http://umami-2:3000`);
    await expect(allowedInternalOrigin("http://umami-2:3000", "Umami")).resolves.toBe("http://umami-2:3000");
  });

  it("rejects anything that is not an exact allowlist entry", async () => {
    vi.stubEnv("UMAMI_INTERNAL_ORIGINS", INTERNAL);
    await expect(allowedInternalOrigin(`${INTERNAL}/x`, "Umami")).resolves.toBeNull();
    await expect(allowedInternalOrigin("http://umami.evil.example", "Umami")).resolves.toBeNull();
    await expect(allowedInternalOrigin("http://umami:3000@evil.example", "Umami")).resolves.toBeNull();
    await expect(allowedInternalOrigin(INTERNAL, "Plausible")).resolves.toBeNull();
  });
});

describe("screenSelfHostedOrigin allowlist", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("returns the allowlisted internal origin even in the Docker edition", async () => {
    vi.stubEnv("UMAMI_INTERNAL_ORIGINS", INTERNAL);
    vi.stubEnv("CRAWL_GATEWAY_URL", "http://crawl-gateway:8090");
    await expect(screenSelfHostedOrigin(INTERNAL, "Umami")).resolves.toBe(INTERNAL);
  });

  it("still refuses arbitrary internal origins when CRAWL_GATEWAY_URL is set", async () => {
    vi.stubEnv("CRAWL_GATEWAY_URL", "http://crawl-gateway:8090");
    await expect(screenSelfHostedOrigin("http://192.168.1.1", "Umami")).rejects.toThrow();
    await expect(screenSelfHostedOrigin("http://127.0.0.1:3000", "Umami")).rejects.toThrow();
    await expect(screenSelfHostedOrigin(INTERNAL, "Umami")).rejects.toThrow();
  });
});
