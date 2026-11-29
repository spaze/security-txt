<?php
/**
 * @testCase
 * @noinspection PhpUnhandledExceptionInspection
 */
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Fetcher;

use Composer\Autoload\ClassLoader;
use IPLib\Factory;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostIpAddressNotPublicException;
use Spaze\SecurityTxt\SecurityTxtHost;
use Tester\Assert;
use Tester\TestCase;
use Uri\WhatWg\Url;

// Not the usual bootstrap, its autoloader would find ip-lib, which is installed for the other tests
require __DIR__ . '/../../vendor/nette/tester/src/bootstrap.php';
require __DIR__ . '/../../vendor/composer/ClassLoader.php';
$loader = new ClassLoader();
$loader->addPsr4('Spaze\\SecurityTxt\\', __DIR__ . '/../../src/');
$loader->register();

final class SecurityTxtIpAddressValidatorNoIpLibTest extends TestCase
{

	public function testValidateWithoutIpLib(): void
	{
		Assert::false(class_exists(Factory::class));
		$validator = new SecurityTxtIpAddressValidator();
		$url = new Url('https://example.com/');
		$host = new SecurityTxtHost($url);
		$ipAddresses = [
			// The ranges that only ip-lib refuses
			'192.88.99.0' => true,
			'192.88.99.255' => true,
			'224.0.0.0' => true,
			'239.255.255.255' => true,
			'3fff::' => true,
			'3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff' => true,
			'64:ff9b::e000:1' => true,
			// What is refused without it too
			'127.0.0.1' => false,
			'2001::' => false,
			'2001:db8::1' => false,
			'64:ff9b::7f00:1' => false,
			'::a9fe:a9fe' => false,
			'1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' => false,
			'4000::' => false,
			'5f00::' => false,
			'fec0::' => false,
			'ff00::' => false,
			// Public
			'8.8.8.8' => true,
			'64:ff9b::808:808' => true,
			'2001:3f48:2244:344::127.0.0.1' => true,
		];
		$accepted = [];
		foreach (array_keys($ipAddresses) as $ipAddress) {
			try {
				$validator->validate($ipAddress, str_contains($ipAddress, ':') ? SecurityTxtIpAddressType::V6 : SecurityTxtIpAddressType::V4, $host, $url);
				$accepted[$ipAddress] = true;
			} catch (SecurityTxtHostIpAddressNotPublicException) {
				$accepted[$ipAddress] = false;
			}
		}
		Assert::same($ipAddresses, $accepted);
	}

}

new SecurityTxtIpAddressValidatorNoIpLibTest()->run();
