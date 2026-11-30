<?php
/**
 * @testCase
 * @noinspection PhpUnhandledExceptionInspection
 */
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Fetcher;

use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotParseHostnameException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtFetcherException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostIpAddressInvalidException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostIpAddressNotPublicException;
use Spaze\SecurityTxt\SecurityTxtHost;
use Tester\Assert;
use Tester\TestCase;
use Uri\WhatWg\Url;

require __DIR__ . '/../bootstrap.php';

final class SecurityTxtIpAddressValidatorTest extends TestCase
{

	private SecurityTxtIpAddressValidator $validator;


	public function __construct()
	{
		$this->validator = new SecurityTxtIpAddressValidator();
	}


	/**
	 * Checked against what was typed, so a fixture spelled a way production would not produce fails here: `808` parses to the host `0.0.3.40` and `Example.COM` to
	 * `example.com`, and a data row written against the spelling typed here would otherwise assert a message that can never be produced.
	 *
	 * @throws SecurityTxtCannotParseHostnameException
	 */
	private function host(string $host): SecurityTxtHost
	{
		$built = new SecurityTxtHost(new Url("https://{$host}/"));
		Assert::same($host, $built->getUnicode(), "the fixture {$host} is not how this host reads");
		return $built;
	}


	/**
	 * @return list<array{0:string, 1:SecurityTxtIpAddressType, 2:bool}>
	 */
	public function getIpAddresses(): array
	{
		return [
			['1.1.1.1', SecurityTxtIpAddressType::V4, true],
			['2001:1337:42:ec00:2468:7ea:cafe:d00d', SecurityTxtIpAddressType::V6, true],
			['127.0.0.1', SecurityTxtIpAddressType::V4, false],
			['192.168.1.1', SecurityTxtIpAddressType::V4, false],
			['10.1.2.3', SecurityTxtIpAddressType::V4, false],
			['::1', SecurityTxtIpAddressType::V6, false],
			['fe80::1ff:fe23:4567:890a', SecurityTxtIpAddressType::V6, false],
			['2001:3f48:2244:344::127.0.0.1', SecurityTxtIpAddressType::V6, true], // Written as RFC 6052 writes a NAT64 prefix that a network picks itself, which can't be told from any other address, so this is 2001:3f48:2244:344::7f00:1
			['2001:3f48:2244:344::192.168.1.1', SecurityTxtIpAddressType::V6, true],
			['2001:3f48:2244:344::10.1.2.3', SecurityTxtIpAddressType::V6, true],
			['2001:3f48:2244:344::192.0.2.33', SecurityTxtIpAddressType::V6, true],
			['::ffff:127.0.0.1', SecurityTxtIpAddressType::V6, false],
			['::ffff:192.168.1.1', SecurityTxtIpAddressType::V6, false],
			['::ffff:10.1.2.3', SecurityTxtIpAddressType::V6, false],
			['::ffff:192.0.2.33', SecurityTxtIpAddressType::V6, false],
			['64:ff9b::a9fe:a9fe', SecurityTxtIpAddressType::V6, false], // NAT64 well-known prefix (RFC 6052) embedding 169.254.169.254, rejected
			['64:ff9b::0a00:0001', SecurityTxtIpAddressType::V6, false], // NAT64 well-known prefix embedding 10.0.0.1, rejected
			['64:ff9b::7f00:0001', SecurityTxtIpAddressType::V6, false], // NAT64 well-known prefix embedding 127.0.0.1, rejected
			['64:ff9b::0808:0808', SecurityTxtIpAddressType::V6, true], // NAT64 well-known prefix embedding public 8.8.8.8, allowed (a DNS64 host reaches an IPv4-only site this way)
			['64:ff9b::0101:0101', SecurityTxtIpAddressType::V6, true], // NAT64 well-known prefix embedding public 1.1.1.1, allowed
			['64:ff9b:1::a9fe:a9fe', SecurityTxtIpAddressType::V6, false], // NAT64 local-use prefix (RFC 8215), rejected whole
			['64:ff9b:1::0808:0808', SecurityTxtIpAddressType::V6, false], // NAT64 local-use prefix rejected whole even for a public-embedded target
			['64:ff9b::e000:1', SecurityTxtIpAddressType::V6, false], // NAT64 well-known prefix embedding 224.0.0.1, which ip-lib refuses, PHP doesn't
			['64:ff9b::c058:6301', SecurityTxtIpAddressType::V6, false], // NAT64 well-known prefix embedding 192.88.99.1, the same
			['64:ff9b::dfff:ffff', SecurityTxtIpAddressType::V6, true], // NAT64 well-known prefix embedding public 223.255.255.255, the IPv4 address takes all of the last 32 bits
			['64:ff9b::8.8.8.8', SecurityTxtIpAddressType::V6, true], // 64:ff9b::808:808 written as RFC 6052 allows too, which PHP's range flags refuse as if it was IPv4-mapped
			['64:ff9a:ffff:ffff:ffff:ffff:808:808', SecurityTxtIpAddressType::V6, false], // Right before and right after the NAT64 well-known prefix, 8.8.8.8 in the last 32 bits doesn't make it public
			['64:ff9b::1:808:808', SecurityTxtIpAddressType::V6, false],
			['2001:0:808:808:8000:fe44:fefe:fefe', SecurityTxtIpAddressType::V6, false], // Teredo (RFC 4380) with public addresses inside, 8.8.8.8 is the server and 1.1.1.1 the client, whose address is stored with every bit inverted
			['2001:0:808:808:8000:fe44:80ff:fffe', SecurityTxtIpAddressType::V6, false], // Teredo, the same with 127.0.0.1 as the client
			['2001::', SecurityTxtIpAddressType::V6, false], // The first and the last address of the Teredo prefix
			['2001:0:ffff:ffff:ffff:ffff:ffff:ffff', SecurityTxtIpAddressType::V6, false],
			['1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', SecurityTxtIpAddressType::V6, false], // The addresses right before and right after 2000::/3, the global unicast range
			['4000::', SecurityTxtIpAddressType::V6, false],
			['::a9fe:a9fe', SecurityTxtIpAddressType::V6, false], // IPv4-compatible (RFC 4291) embedding 169.254.169.254, outside 2000::/3 and accepted by PHP
			['2000::', SecurityTxtIpAddressType::V6, true], // The first and the last address of 2000::/3
			['3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', SecurityTxtIpAddressType::V6, true],
			['3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff', SecurityTxtIpAddressType::V6, true], // The addresses right before and right after 3fff::/20, the documentation range inside 2000::/3
			['3fff:1000::', SecurityTxtIpAddressType::V6, true],
			['192.88.98.255', SecurityTxtIpAddressType::V4, true], // The addresses right before and right after 192.88.99.0/24
			['192.88.100.0', SecurityTxtIpAddressType::V4, true],
			['223.255.255.255', SecurityTxtIpAddressType::V4, true], // The address right before 224.0.0.0/4, the one right after is refused by PHP
		];
	}


	/** @dataProvider getIpAddresses */
	public function testValidatePublicIpAddress(string $ipAddress, SecurityTxtIpAddressType $type, bool $isValid): void
	{
		if ($isValid) {
			Assert::noError(function () use ($ipAddress, $type): void {
				$this->validator->validate($ipAddress, $type, $this->host('example.com'), new Url('https://example.com/'));
			});
		} else {
			Assert::throws(function () use ($ipAddress, $type): void {
				$this->validator->validate($ipAddress, $type, $this->host('example.com'), new Url('https://example.com/'));
			}, SecurityTxtHostIpAddressNotPublicException::class, "Host example.com resolves to a non-public IP address {$ipAddress}");
		}
	}


	/**
	 * Both ends of every range that IANA's IPv4 and IPv6 special-purpose address registries list as not globally reachable, or don't say, and of a few more that aren't in
	 * them. PHP and ip-lib refuse most of them, not this validator, so this is what says when either changes. One assertion, not a data provider, to see every range a
	 * change affects.
	 */
	public function testValidateNotGloballyReachableRanges(): void
	{
		$ranges = [
			'0.0.0.0/8' => ['0.0.0.0', '0.255.255.255'],
			'0.0.0.0/32' => ['0.0.0.0'],
			'10.0.0.0/8' => ['10.0.0.0', '10.255.255.255'],
			'100.64.0.0/10' => ['100.64.0.0', '100.127.255.255'],
			'127.0.0.0/8' => ['127.0.0.0', '127.255.255.255'],
			'169.254.0.0/16' => ['169.254.0.0', '169.254.255.255'],
			'172.16.0.0/12' => ['172.16.0.0', '172.31.255.255'],
			'192.0.0.0/24' => ['192.0.0.0', '192.0.0.255'],
			'192.0.0.0/29' => ['192.0.0.0', '192.0.0.7'],
			'192.0.0.8/32' => ['192.0.0.8'],
			'192.0.0.170/32' => ['192.0.0.170'],
			'192.0.0.171/32' => ['192.0.0.171'],
			'192.0.2.0/24' => ['192.0.2.0', '192.0.2.255'],
			'192.88.99.0/24' => ['192.88.99.0', '192.88.99.255'],
			'192.88.99.2/32' => ['192.88.99.2'],
			'192.168.0.0/16' => ['192.168.0.0', '192.168.255.255'],
			'198.18.0.0/15' => ['198.18.0.0', '198.19.255.255'],
			'198.51.100.0/24' => ['198.51.100.0', '198.51.100.255'],
			'203.0.113.0/24' => ['203.0.113.0', '203.0.113.255'],
			'224.0.0.0/4' => ['224.0.0.0', '239.255.255.255'],
			'240.0.0.0/4' => ['240.0.0.0', '255.255.255.255'],
			'255.255.255.255/32' => ['255.255.255.255'],
			'::/128' => ['::'],
			'::1/128' => ['::1'],
			'::ffff:0:0/96' => ['::ffff:0:0', '::ffff:ffff:ffff'],
			'64:ff9b:1::/48' => ['64:ff9b:1::', '64:ff9b:1:ffff:ffff:ffff:ffff:ffff'],
			'100::/64' => ['100::', '100::ffff:ffff:ffff:ffff'],
			'100:0:0:1::/64' => ['100:0:0:1::', '100:0:0:1:ffff:ffff:ffff:ffff'],
			'2001::/23' => ['2001::', '2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'2001::/32' => ['2001::', '2001:0:ffff:ffff:ffff:ffff:ffff:ffff'],
			'2001:2::/48' => ['2001:2::', '2001:2:0:ffff:ffff:ffff:ffff:ffff'],
			'2001:10::/28' => ['2001:10::', '2001:1f:ffff:ffff:ffff:ffff:ffff:ffff'],
			'2001:db8::/32' => ['2001:db8::', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff'],
			'2002::/16' => ['2002::', '2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'3fff::/20' => ['3fff::', '3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'5f00::/16' => ['5f00::', '5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'fc00::/7' => ['fc00::', 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'fe80::/10' => ['fe80::', 'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'fec0::/10' => ['fec0::', 'feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
			'ff00::/8' => ['ff00::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
		];
		$refused = [];
		foreach ($ranges as $range => $ipAddresses) {
			foreach ($ipAddresses as $ipAddress) {
				try {
					$type = str_contains($ipAddress, ':') ? SecurityTxtIpAddressType::V6 : SecurityTxtIpAddressType::V4;
					$this->validator->validate($ipAddress, $type, $this->host('example.com'), new Url('https://example.com/'));
				} catch (SecurityTxtHostIpAddressNotPublicException) {
					$refused[$range][] = $ipAddress;
				}
			}
		}
		Assert::same($ranges, $refused);
	}


	/**
	 * @return list<array{0:string, 1:SecurityTxtIpAddressType, 2:string}>
	 */
	public function getInvalidIpAddresses(): array
	{
		return [
			['fe80::1ff:fe23:4567:890a%3', SecurityTxtIpAddressType::V6, 'IPv6'],
			['foo', SecurityTxtIpAddressType::V4, 'IPv4'],
			['foo', SecurityTxtIpAddressType::V6, 'IPv6'],
			['1.1.1.0', SecurityTxtIpAddressType::V6, 'IPv6'], // a valid IPv4 address is not a valid IPv6 address
			['2001:1337:42:ec00:2468:7ea:cafe:d00d', SecurityTxtIpAddressType::V4, 'IPv4'], // and vice versa
		];
	}


	/**
	 * Every case, so one added later has to be given a filter flag instead of being filtered as one of these.
	 */
	public function testValidateEveryType(): void
	{
		$validated = [];
		foreach (SecurityTxtIpAddressType::cases() as $type) {
			foreach (['1.1.1.1', '2001:1337:42:ec00:2468:7ea:cafe:d00d'] as $ipAddress) {
				try {
					$this->validator->validate($ipAddress, $type, $this->host('example.com'), new Url('https://example.com/'));
					$validated[$type->name][$ipAddress] = true;
				} catch (SecurityTxtHostIpAddressInvalidException) {
					$validated[$type->name][$ipAddress] = false;
				}
			}
		}
		Assert::same([
			'V4' => ['1.1.1.1' => true, '2001:1337:42:ec00:2468:7ea:cafe:d00d' => false],
			'V6' => ['1.1.1.1' => false, '2001:1337:42:ec00:2468:7ea:cafe:d00d' => true],
		], $validated);
	}


	/** @dataProvider getInvalidIpAddresses */
	public function testValidateInvalidIpAddress(string $ipAddress, SecurityTxtIpAddressType $type, string $typeLabel): void
	{
		Assert::throws(function () use ($ipAddress, $type): void {
			$this->validator->validate($ipAddress, $type, $this->host('example.com'), new Url('https://example.com/'));
		}, SecurityTxtHostIpAddressInvalidException::class, "Host example.com resolves to an invalid {$typeLabel} address {$ipAddress}");
	}


	/**
	 * @return array<string, array{0:string, 1:SecurityTxtIpAddressType, 2:class-string<SecurityTxtFetcherException>, 3:string}>
	 */
	public function getNonPublicAndInvalid(): array
	{
		return [
			'not public' => ['127.0.0.1', SecurityTxtIpAddressType::V4, SecurityTxtHostIpAddressNotPublicException::class, 'resolves to a non-public IP address 127.0.0.1'],
			'invalid' => ['1.1.1.0', SecurityTxtIpAddressType::V6, SecurityTxtHostIpAddressInvalidException::class, 'resolves to an invalid IPv6 address 1.1.1.0'],
		];
	}


	/**
	 * Both of these name the host, and both took it as a string until now, so an internationalized one was percent-encoded here while the same host read as itself in every
	 * other fetch failure. The address is what these are about, but the host is what a reader recognises.
	 *
	 * @param class-string<SecurityTxtFetcherException> $class
	 * @dataProvider getNonPublicAndInvalid
	 */
	public function testAnInternationalizedHostReadsAsItself(string $ipAddress, SecurityTxtIpAddressType $type, string $class, string $expected): void
	{
		$host = "h\u{E1}\u{10D}ky.example";
		// Built out here rather than inside the closure: `host()` throws, and a throw in there would be weighed against the expected class instead of failing outright
		$securityTxtHost = $this->host($host);
		Assert::throws(function () use ($ipAddress, $type, $securityTxtHost, $host): void {
			$this->validator->validate($ipAddress, $type, $securityTxtHost, new Url("https://{$host}/"));
		}, $class, "Host {$host} {$expected}");
	}

}

(new SecurityTxtIpAddressValidatorTest())->run();
