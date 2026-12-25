<?php
/**
 * @testCase
 * @noinspection PhpUnhandledExceptionInspection
 */
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Check;

use Spaze\SecurityTxt\Fetcher\DnsLookup\SecurityTxtPhpDnsProvider;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtFetcherException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtNotFoundException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtOnlyIpv6HostButIpv6DisabledException;
use Spaze\SecurityTxt\Fetcher\HttpClients\SecurityTxtFetcherCurlClient;
use Spaze\SecurityTxt\Fetcher\SecurityTxtFetcher;
use Spaze\SecurityTxt\Fetcher\SecurityTxtIpAddressValidator;
use Spaze\SecurityTxt\Fetcher\SecurityTxtRedirects;
use Spaze\SecurityTxt\Fields\SecurityTxtExpiresFactory;
use Spaze\SecurityTxt\Json\SecurityTxtJsonValueFactory;
use Spaze\SecurityTxt\Parser\SecurityTxtParser;
use Spaze\SecurityTxt\Parser\SecurityTxtSplitLines;
use Spaze\SecurityTxt\Parser\SecurityTxtUrlParser;
use Spaze\SecurityTxt\Parser\SplitProviders\SecurityTxtPregSplitProvider;
use Spaze\SecurityTxt\Signature\Providers\SecurityTxtSignatureGnuPgProvider;
use Spaze\SecurityTxt\Signature\SecurityTxtSignature;
use Spaze\SecurityTxt\Validator\SecurityTxtValidator;
use Spaze\SecurityTxt\Violations\SecurityTxtExpiresTooLong;
use Spaze\SecurityTxt\Violations\SecurityTxtLineNoEol;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesSeparatorNotComma;
use Spaze\SecurityTxt\Violations\SecurityTxtSpecViolation;
use Tester\Assert;
use Tester\TestCase;
use Uri\WhatWg\Url;
use function Spaze\SecurityTxt\Test\gnupgHomeDir;
use function Spaze\SecurityTxt\Test\needsInternet;

require __DIR__ . '/../bootstrap.php';

/**
 * Hosts checked over the network, each one for a path nothing else reaches: one that only answers over IPv6, one that redirects and then has no file, one that
 * redirects to a web page, one on an internationalized name, one whose file lives on another host entirely, one that sends a relative `Location`, one with errors
 * against numbered lines, one whose other location is a decoy, one carrying a cleartext signature, and one checked with IPv6 on.
 *
 * All but `www.michalspacek.cz` are on `securitytxttestcases.com`, which exists only for these tests, so what they serve changes only on purpose. Each host asserts the one
 * thing it is in the list for, and one host is one test so that a host which stops driving its path says so in red rather than going quietly stale. That is
 * also why `@testCase` sits in the file's opening docblock and not this one: Tester reads annotations out of the first docblock in a file and no other, and without it all
 * run in one process, where the first host to drift ends the run and takes the others with it unreported.
 * Every check but the last one runs with IPv6 off, because otherwise which path a host takes depends on whether the machine has a v6 route: the test case hosts have
 * an IPv6 address too, and without a route the connection to it never opens. The cost is that an IPv6 fetch is exercised only where there's a route, and that the host listed for
 * answering only over IPv6 reaches the disabled path instead, which is a path worth having either way.
 */
final class SecurityTxtCheckHostSmokeTest extends TestCase
{

	private function getCheckHost(): SecurityTxtCheckHost
	{
		$urlParser = new SecurityTxtUrlParser();
		$splitProvider = new SecurityTxtPregSplitProvider();
		$splitLines = new SecurityTxtSplitLines($splitProvider);
		$fetcher = new SecurityTxtFetcher(new SecurityTxtFetcherCurlClient(), $urlParser, $splitLines, new SecurityTxtPhpDnsProvider(), new SecurityTxtIpAddressValidator());
		$signature = new SecurityTxtSignature(new SecurityTxtSignatureGnuPgProvider(gnupgHomeDir()));
		$parser = new SecurityTxtParser(new SecurityTxtValidator(), $signature, new SecurityTxtExpiresFactory(), $splitLines, $splitProvider, new SecurityTxtJsonValueFactory());
		return new SecurityTxtCheckHost($parser, $fetcher, new SecurityTxtCheckHostResultFactory(), $urlParser);
	}


	/**
	 * `ipv6-only` publishes no address other than an IPv6 one, so with IPv6 off it is the one host here that reaches the refusal rather than a lookup that finds nothing,
	 * and the two are worth telling apart because only one of them is this library deciding something.
	 */
	public function testAHostWithOnlyAnIpv6AddressIsRefusedRatherThanNotFound(): void
	{
		needsInternet();
		$e = Assert::throws(function (): void {
			$this->getCheckHost()->check(new Url('https://ipv6-only.securitytxttestcases.com'), noIpv6: true);
		}, SecurityTxtOnlyIpv6HostButIpv6DisabledException::class);
		assert($e instanceof SecurityTxtOnlyIpv6HostButIpv6DisabledException);
		Assert::contains('ipv6-only.securitytxttestcases.com', $e->getMessage());
	}


	/**
	 * Both locations redirect to `not-found` and 404 there, so the exception says nothing a host with no file at all would not also say. What this host
	 * covers is that the chain is carried into the exception, and pinning where it went is what notices the day the redirect stops happening and the row stops being this.
	 */
	public function testARedirectEndingInNoFileCarriesTheChain(): void
	{
		needsInternet();
		$e = Assert::throws(function (): void {
			$this->getCheckHost()->check(new Url('https://redirects-to-404.securitytxttestcases.com'), noIpv6: true);
		}, SecurityTxtNotFoundException::class);
		assert($e instanceof SecurityTxtNotFoundException);
		Assert::same([
			'https://redirects-to-404.securitytxttestcases.com/.well-known/security.txt' => ['https://not-found.securitytxttestcases.com/.well-known/security.txt'],
			'https://redirects-to-404.securitytxttestcases.com/security.txt' => ['https://not-found.securitytxttestcases.com/security.txt'],
		], $e->getAllRedirects());
	}


	/**
	 * Both locations redirect to `html.securitytxttestcases.com`, which answers with a web page, so unlike every other host that ends up not found the fetch itself
	 * succeeded and the content is what failed. The message is what says so, because whether a response was a web page or merely too long to be a `security.txt` is decided
	 * on the way into the exception and kept nowhere else: `getIpAddresses()` carries the status but is keyed by address, so the two locations collapse into one entry
	 * because both are answered from the same address, and a 200 alone is also what a file too long to read would leave behind.
	 */
	public function testAWebPageWhereTheFileShouldBeIsFetchedAndThenRejected(): void
	{
		needsInternet();
		$e = Assert::throws(function (): void {
			$this->getCheckHost()->check(new Url('https://redirects-to-html.securitytxttestcases.com'), noIpv6: true);
		}, SecurityTxtNotFoundException::class);
		assert($e instanceof SecurityTxtNotFoundException);
		Assert::contains('regular HTML page (final page after redirects)', $e->getMessage());
	}


	/**
	 * The host reads as itself everywhere a person sees it, and the A-labels it is looked up by appear nowhere. `háčkyčárky` is the regression host for the lookup that
	 * used to hand `dns_get_record()` the readable name and find nothing.
	 */
	public function testAnInternationalizedHostReadsAsItselfThroughout(): void
	{
		needsInternet();
		$host = "h\u{E1}\u{10D}ky\u{10D}\u{E1}rky.securitytxttestcases.com";
		$e = Assert::throws(function () use ($host): void {
			$this->getCheckHost()->check(new Url("https://{$host}/"), noIpv6: true);
		}, SecurityTxtFetcherException::class);
		assert($e instanceof SecurityTxtFetcherException);
		// Resolved, so the failure is about the file rather than the name: the A-label lookup worked
		Assert::type(SecurityTxtNotFoundException::class, $e);
		Assert::contains($host, $e->getMessage());
		Assert::notContains('xn--', $e->getMessage());
	}


	/**
	 * A file found on another host is still a check of the host that was asked for: `redirects-to-valid` redirects to `valid`, and the result has to go on naming the first while
	 * reporting where it ended up. That a violation about the response names the URL that answered instead is `SecurityTxtFetcherTest::testAContentTypeIsReportedAtTheUrlThatSentIt`,
	 * which builds the redirect itself.
	 */
	public function testAFileFoundOnAnotherHostStillNamesTheHostAsked(): void
	{
		needsInternet();
		$result = $this->getCheckHost()->check(new Url('https://redirects-to-valid.securitytxttestcases.com'), noIpv6: true);
		Assert::same('https://valid.securitytxttestcases.com/.well-known/security.txt', $result->getFinalUrl()->toUnicodeString());
		Assert::same('redirects-to-valid.securitytxttestcases.com', $result->getHost()->getAscii());
	}


	/**
	 * `relative-redirect` answers `/security.txt` with `Location: /.well-known/security.txt`, the only relative one here, and what is recorded is that header resolved against the
	 * URL it came from. A fetcher that kept it as it arrived would store a path where a URL belongs, and the recorded destination is the only place that would show it. Note
	 * what this cannot see: the raw header is not kept, so the day the host starts sending an absolute `Location` the recorded chain is identical and this still passes while
	 * the only relative one in the list has quietly gone.
	 */
	public function testARelativeLocationIsRecordedResolved(): void
	{
		needsInternet();
		$result = $this->getCheckHost()->check(new Url('https://relative-redirect.securitytxttestcases.com/'), noIpv6: true);
		$redirects = array_map(fn(SecurityTxtRedirects $chain): array => $chain->toStrings(), $result->getRedirects());
		Assert::same(['https://relative-redirect.securitytxttestcases.com/.well-known/security.txt'], $redirects['https://relative-redirect.securitytxttestcases.com/security.txt'] ?? []);
	}


	/**
	 * The only host here whose file has errors against numbered lines, so it is the only one that runs them through a check end to end. It has a warning too, because errors
	 * and warnings are two collections reached by two callers.
	 */
	public function testAFileWithViolationsOnNumberedLines(): void
	{
		needsInternet();
		$result = $this->getCheckHost()->check(new Url('https://line-violations.securitytxttestcases.com/'), noIpv6: true);
		$getClasses = fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations);
		Assert::same([3 => [SecurityTxtLineNoEol::class, SecurityTxtPreferredLanguagesSeparatorNotComma::class]], array_map($getClasses, $result->getLineErrors()));
		Assert::same([2 => [SecurityTxtExpiresTooLong::class]], array_map($getClasses, $result->getLineWarnings()));
	}


	/**
	 * Both locations answer and the right one has to win: `decoy` serves the file at `/.well-known/security.txt`, while `/security.txt` redirects to an error page
	 * that returns 200 and HTML. A fetcher that took whichever responded first would report a web page as a `security.txt`, and `redirects-to-html` cannot catch
	 * that because both of its locations end up at the same page. Nothing about the winning response is flagged either, and its `Content-Type` has
	 * `charset=UTF-8`, spelled in a case the comparison has to ignore.
	 */
	public function testTheWellKnownLocationWinsOverADecoy(): void
	{
		needsInternet();
		$result = $this->getCheckHost()->check(new Url('https://decoy.securitytxttestcases.com/'), noIpv6: true);
		Assert::same('https://decoy.securitytxttestcases.com/.well-known/security.txt', $result->getFinalUrl()->toUnicodeString());
		Assert::same([], $result->getFetchErrors());
		Assert::same([], $result->getFetchWarnings());
	}


	/**
	 * The only signed file in the list, so the only one that runs the whole path: fetched over the wire, recognized as a cleartext signature, split, and handed to gnupg. What
	 * comes back is the issuer the signature names, not a verdict on it. That key is deliberately absent from `tests/gnupg`, which is the ordinary case when checking someone
	 * else's file and the one `SecurityTxtSignature::isSignatureKindaOkay()` exists to allow, so gnupg reports `KEY_MISSING` and reads the fingerprint out of the packet. The
	 * fingerprint is still worth asserting because it is a key this library's author controls: it moves when that key is rotated, deliberately, and not when a host edits a file.
	 */
	public function testASignedFileReportsTheIssuerItNames(): void
	{
		needsInternet();
		$result = $this->getCheckHost()->check(new Url('https://www.michalspacek.cz/'), noIpv6: true);
		Assert::same('4BD4C403AF2F9FCCB151FE61B64BDD6E464AB529', $result->getSecurityTxt()->getSignatureVerifyResult()?->getKeyFingerprint());
	}


	/**
	 * Fetched over IPv6 where there's a route, and over IPv4 where there isn't, the file has to be found either way
	 */
	public function testAHostWithBothAddressesIsCheckedWithoutAnIpv6Route(): void
	{
		needsInternet();
		$result = $this->getCheckHost()->check(new Url('https://valid.securitytxttestcases.com/'));
		Assert::same('https://valid.securitytxttestcases.com/.well-known/security.txt', $result->getFinalUrl()->toUnicodeString());
		Assert::true($result->isValid());
	}

}

new SecurityTxtCheckHostSmokeTest()->run();
