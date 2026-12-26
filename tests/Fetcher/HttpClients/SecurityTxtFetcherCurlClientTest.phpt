<?php
/**
 * @testCase
 * @noinspection PhpDocMissingThrowsInspection
 * @noinspection PhpUnhandledExceptionInspection
 */
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Fetcher;

use LogicException;
use ReflectionMethod;
use Spaze\SecurityTxt\Fetcher\DnsLookup\SecurityTxtPhpDnsProvider;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotConnectException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotOpenUrlException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotOpenUrlUserAgentInvalidException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtConnectedToWrongIpAddressException;
use Spaze\SecurityTxt\Fetcher\HttpClients\SecurityTxtFetcherCurlClient;
use Spaze\SecurityTxt\Fetcher\SecurityTxtRedirects;
use Spaze\SecurityTxt\SecurityTxtHost;
use Tester\Assert;
use Tester\TestCase;
use Uri\WhatWg\Url;
use function Spaze\SecurityTxt\Test\needsInternet;

require __DIR__ . '/../../bootstrap.php';

final class SecurityTxtFetcherCurlClientTest extends TestCase
{

	private SecurityTxtPhpDnsProvider $dnsProvider;


	public function __construct()
	{
		$this->dnsProvider = new SecurityTxtPhpDnsProvider();
	}


	public function testGetResponse(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient();
		$url = new Url('https://html.securitytxttestcases.com/');
		$ipAddress = $this->dnsProvider->getRecords($url, new SecurityTxtHost(new Url('https://html.securitytxttestcases.com/')))->getIpRecord();
		if ($ipAddress === null) {
			Assert::fail("Can't find an IP address for html.securitytxttestcases.com");
		} else {
			$response = $client->getResponse(
				new SecurityTxtFetcherUrl($url, new SecurityTxtRedirects()),
				new SecurityTxtHost(new Url('https://html.securitytxttestcases.com/')),
				$ipAddress,
				SecurityTxtIpAddressType::V4,
			);
			Assert::contains('<!-- test-case: html -->', $response->getContents());
			Assert::same(200, $response->getHttpCode());
			Assert::true(str_starts_with($response->getHeader('Content-Type') ?? '', 'text/html'));
			Assert::false($response->isTruncated());
		}
	}


	public function testGetResponseTruncated(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient();
		$url = new Url('https://large-file.securitytxttestcases.com/.well-known/security.txt');
		$ipAddress = $this->dnsProvider->getRecords($url, new SecurityTxtHost(new Url('https://large-file.securitytxttestcases.com/')))->getIpRecord();
		if ($ipAddress === null) {
			Assert::fail("Can't find an IP address for large-file.securitytxttestcases.com");
		} else {
			$response = $client->getResponse(
				new SecurityTxtFetcherUrl($url, new SecurityTxtRedirects()),
				new SecurityTxtHost(new Url('https://large-file.securitytxttestcases.com/')),
				$ipAddress,
				SecurityTxtIpAddressType::V4,
			);
			Assert::same(200, $response->getHttpCode());
			Assert::true($response->isTruncated());
		}
	}


	public function testGetResponseMaxResponseLengthSetting(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient(maxResponseLength: 100_000);
		$url = new Url('https://large-file.securitytxttestcases.com/.well-known/security.txt');
		$ipAddress = $this->dnsProvider->getRecords($url, new SecurityTxtHost(new Url('https://large-file.securitytxttestcases.com/')))->getIpRecord();
		if ($ipAddress === null) {
			Assert::fail("Can't find an IP address for large-file.securitytxttestcases.com");
		} else {
			$response = $client->getResponse(
				new SecurityTxtFetcherUrl($url, new SecurityTxtRedirects()),
				new SecurityTxtHost(new Url('https://large-file.securitytxttestcases.com/')),
				$ipAddress,
				SecurityTxtIpAddressType::V4,
			);
			Assert::same(200, $response->getHttpCode());
			Assert::false($response->isTruncated());
			Assert::true(strlen($response->getContents()) > 10_000);
		}
	}


	/**
	 * Data keeps arriving above the stall limit for longer than the timeout, so the timeout is what gives the hop up
	 */
	public function testGetResponseTimeout(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient(timeout: 1, connectTimeout: 1);
		$url = new Url('https://slow.securitytxttestcases.com/.well-known/security.txt');
		$ipAddress = $this->dnsProvider->getRecords($url, new SecurityTxtHost(new Url('https://slow.securitytxttestcases.com/')))->getIpRecord();
		if ($ipAddress === null) {
			Assert::fail("Can't find an IP address for slow.securitytxttestcases.com");
		} else {
			Assert::throws(function () use ($client, $url, $ipAddress): void {
				$client->getResponse(
					new SecurityTxtFetcherUrl($url, new SecurityTxtRedirects()),
					new SecurityTxtHost(new Url('https://slow.securitytxttestcases.com/')),
					$ipAddress,
					SecurityTxtIpAddressType::V4,
				);
			}, SecurityTxtCannotOpenUrlException::class, "Can't open https://slow.securitytxttestcases.com/.well-known/security.txt using its IPv4 address %a% (Timeout was reached)");
		}
	}


	/**
	 * The body arrives inside the timeout but only after the stall window derived from it, so the stall detection is what gives the hop up. The delay has to stay between
	 * the two, 5 < 9 < 12 here: move it above the timeout and a hop given up for the wrong reason would still pass this
	 */
	public function testGetResponseStalled(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient(timeout: 12, connectTimeout: 2);
		$url = new Url('https://stalled.securitytxttestcases.com/.well-known/security.txt');
		$ipAddress = $this->dnsProvider->getRecords($url, new SecurityTxtHost(new Url('https://stalled.securitytxttestcases.com/')))->getIpRecord();
		if ($ipAddress === null) {
			Assert::fail("Can't find an IP address for stalled.securitytxttestcases.com");
		} else {
			Assert::throws(function () use ($client, $url, $ipAddress): void {
				$client->getResponse(
					new SecurityTxtFetcherUrl($url, new SecurityTxtRedirects()),
					new SecurityTxtHost(new Url('https://stalled.securitytxttestcases.com/')),
					$ipAddress,
					SecurityTxtIpAddressType::V4,
				);
			}, SecurityTxtCannotOpenUrlException::class, "Can't open https://stalled.securitytxttestcases.com/.well-known/security.txt using its IPv4 address %a% (Timeout was reached)");
		}
	}


	public function testGetResponseSettingHost(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient();
		Assert::throws(function () use ($client): void {
			$client->getResponse(new SecurityTxtFetcherUrl(new Url('https://html.securitytxttestcases.com/'), new SecurityTxtRedirects()), new SecurityTxtHost(new Url('https://foobar/')), '1.1.1.0', SecurityTxtIpAddressType::V4);
		}, SecurityTxtConnectedToWrongIpAddressException::class, "Can't open https://html.securitytxttestcases.com/, connected to %S% instead of 1.1.1.0 as expected");
	}


	public function testGetResponseCannotOpen(): void
	{
		needsInternet();
		$client = new SecurityTxtFetcherCurlClient();
		Assert::throws(function () use ($client): void {
			$client->getResponse(new SecurityTxtFetcherUrl(new Url('https://com.example/'), new SecurityTxtRedirects()), new SecurityTxtHost(new Url('https://com.example/')), '1.1.1.0', SecurityTxtIpAddressType::V4);
		}, SecurityTxtCannotOpenUrlException::class, "Can't open https://com.example/ using its IPv4 address 1.1.1.0 (%a%)");
	}


	/**
	 * Only a connection that couldn't be made is worth trying again with another IP address, not one that was made and then failed
	 */
	public function testGetResponseCannotConnect(): void
	{
		$listen = STREAM_SERVER_BIND | STREAM_SERVER_LISTEN;
		$closed = stream_socket_server('tcp://127.0.0.1:0');
		// Nothing accepts the connections, so the first one fills the queue and the next one gets no answer
		$full = stream_socket_server('tcp://127.0.0.1:0', flags: $listen, context: stream_context_create(['socket' => ['backlog' => 0]]));
		$silent = stream_socket_server('tcp://127.0.0.1:0');
		assert(is_resource($closed) && is_resource($full) && is_resource($silent));
		$hosts = [
			'refused' => stream_socket_get_name($closed, false),
			'no answer to the connection' => stream_socket_get_name($full, false),
			'no answer to the request' => stream_socket_get_name($silent, false),
		];
		fclose($closed);
		$queued = stream_socket_client("tcp://{$hosts['no answer to the connection']}");
		$client = new SecurityTxtFetcherCurlClient(timeout: 1, connectTimeout: 1);
		$cannotConnect = [];
		foreach ($hosts as $name => $host) {
			$url = new Url("http://{$host}/");
			$exception = Assert::throws(function () use ($client, $url): void {
				$client->getResponse(new SecurityTxtFetcherUrl($url, new SecurityTxtRedirects()), new SecurityTxtHost($url), '127.0.0.1', SecurityTxtIpAddressType::V4);
			}, SecurityTxtCannotOpenUrlException::class);
			$cannotConnect[$name] = $exception?->getPrevious() instanceof SecurityTxtCannotConnectException;
		}
		assert(is_resource($queued));
		Assert::same([
			'refused' => true,
			'no answer to the connection' => true,
			'no answer to the request' => false,
		], $cannotConnect);
	}


	/**
	 * @return list<array{0:string}>
	 */
	public function getInvalidUserAgents(): array
	{
		return [
			["foo\nbar"],
			["foo\r\nbar"],
			["foo\rbar"],
			["foo\tbar"],
		];
	}


	/**
	 * @dataProvider getInvalidUserAgents
	 */
	public function testGetResponseInvalidUserAgent(string $userAgent): void
	{
		$client = new SecurityTxtFetcherCurlClient($userAgent);
		Assert::throws(function () use ($client): void {
			$client->getResponse(new SecurityTxtFetcherUrl(new Url('https://com.example/'), new SecurityTxtRedirects()), new SecurityTxtHost(new Url('https://com.example/')), '1.1.1.0', SecurityTxtIpAddressType::V4);
		}, SecurityTxtCannotOpenUrlUserAgentInvalidException::class, "Can't open https://com.example/, the specified user agent contains a control character and is invalid");
	}


	/**
	 * curl reports a body it can't decode and a `Transfer-Encoding` it rejects with the same error, so the coding is named only when the final response's header lines all
	 * arrived and the failure came with the body, and only from that response's lines, joined, not from a 1xx response before it.
	 */
	public function testTheContentEncodingNamedIsTheFinalResponses(): void
	{
		$headers = [
			'one coding' => ['HTTP/1.1 200 OK', 'Content-Encoding: utf8', ''],
			'two lines' => ['HTTP/1.1 200 OK', 'Content-Encoding: utf8', 'Content-Encoding: gzip', ''],
			'an empty one' => ['HTTP/1.1 200 OK', 'Content-Encoding:', ''],
			'none' => ['HTTP/1.1 200 OK', 'Content-Type: text/plain', ''],
			'the header lines cut short' => ['HTTP/1.1 200 OK', 'Content-Encoding: gzip'],
			'a coding in a 1xx response only' => ['HTTP/1.1 103 Early Hints', 'Content-Encoding: utf8', '', 'HTTP/1.1 200 OK', ''],
			'a coding after a 1xx response' => ['HTTP/1.1 100 Continue', '', 'HTTP/1.1 200 OK', 'Content-Encoding: utf8', ''],
			'only a 1xx response arrived' => ['HTTP/1.1 103 Early Hints', 'Content-Encoding: utf8', ''],
		];
		$method = new ReflectionMethod(SecurityTxtFetcherCurlClient::class, 'getContentEncoding');
		$client = new SecurityTxtFetcherCurlClient('test');
		Assert::same([
			'one coding' => 'utf8',
			'two lines' => 'utf8, gzip',
			'an empty one' => null,
			'none' => null,
			'the header lines cut short' => null,
			'a coding in a 1xx response only' => null,
			'a coding after a 1xx response' => 'utf8',
			'only a 1xx response arrived' => null,
		], array_map(fn(array $lines): mixed => $method->invoke($client, $lines), $headers));
	}


	public function testTheHeadersAreTheFinalResponses(): void
	{
		$headers = [
			'one response' => ['HTTP/1.1 200 OK', 'Content-Type: text/plain', ''],
			'a header in a 1xx response only' => ['HTTP/2 103', 'Content-Type: text/html', '', 'HTTP/2 200', ''],
			'a header in both' => ['HTTP/1.1 103 Early Hints', 'Content-Type: text/html', '', 'HTTP/1.1 200 OK', 'Content-Type: text/plain', ''],
			'two 1xx responses' => ['HTTP/1.1 100 Continue', '', 'HTTP/1.1 103 Early Hints', 'Link: </style.css>; rel=preload', '', 'HTTP/1.1 200 OK', 'Content-Type: text/plain', ''],
		];
		$method = new ReflectionMethod(SecurityTxtFetcherCurlClient::class, 'getHeaders');
		$client = new SecurityTxtFetcherCurlClient('test');
		Assert::same([
			'one response' => ['content-type' => 'text/plain'],
			'a header in a 1xx response only' => [],
			'a header in both' => ['content-type' => 'text/plain'],
			'two 1xx responses' => ['content-type' => 'text/plain'],
		], array_map(fn(array $lines): mixed => $method->invoke($client, $lines), $headers));
	}


	public function testMaxResponseLengthPositive(): void
	{
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(maxResponseLength: 0);
		}, LogicException::class, 'maxResponseLength must be greater than 0');
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(maxResponseLength: -1);
		}, LogicException::class, 'maxResponseLength must be greater than 0');
	}


	public function testTimeoutPositive(): void
	{
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(timeout: 0);
		}, LogicException::class, 'timeout must be greater than 0');
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(timeout: -1);
		}, LogicException::class, 'timeout must be greater than 0');
	}


	public function testConnectTimeoutPositive(): void
	{
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(connectTimeout: 0);
		}, LogicException::class, 'connectTimeout must be greater than 0');
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(connectTimeout: -1);
		}, LogicException::class, 'connectTimeout must be greater than 0');
	}


	public function testConnectTimeoutNotGreaterThanTimeout(): void
	{
		Assert::noError(function (): void {
			new SecurityTxtFetcherCurlClient(null, null, null, null);
		});
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(timeout: 5, connectTimeout: 6);
		}, LogicException::class, 'connectTimeout must not be greater than timeout (timeout is for the whole transfer, connecting included)');
		Assert::throws(function (): void {
			new SecurityTxtFetcherCurlClient(timeout: 3);
		}, LogicException::class, 'connectTimeout must not be greater than timeout (timeout is for the whole transfer, connecting included)');
		Assert::noError(function (): void {
			new SecurityTxtFetcherCurlClient(timeout: 5, connectTimeout: 5);
		});
	}


	/**
	 * Every case in one assertion, keyed by timeout, because the wrong ones together say what broke: timeout 1 catches a window of zero, 11 and up one that keeps growing
	 */
	public function testGetLowSpeedTime(): void
	{
		$expected = [1 => 1, 2 => 1, 3 => 1, 4 => 2, 5 => 2, 9 => 4, 10 => 5, 11 => 5, 30 => 5];
		$actual = [];
		foreach (array_keys($expected) as $timeout) {
			$client = new SecurityTxtFetcherCurlClient(timeout: $timeout, connectTimeout: 1);
			$actual[$timeout] = new ReflectionMethod($client, 'getLowSpeedTime')->invoke($client);
		}
		Assert::same($expected, $actual);
	}

}

(new SecurityTxtFetcherCurlClientTest())->run();
