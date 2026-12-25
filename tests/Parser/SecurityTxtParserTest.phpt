<?php
/**
 * @testCase
 * @noinspection PhpDocMissingThrowsInspection
 * @noinspection PhpUnhandledExceptionInspection
 */
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Parser;

use Closure;
use DateTime;
use DateTimeImmutable;
use Override;
use SensitiveParameter;
use Spaze\SecurityTxt\Exceptions\SecurityTxtError;
use Spaze\SecurityTxt\Exceptions\SecurityTxtWarning;
use Spaze\SecurityTxt\Fetcher\SecurityTxtFetchResult;
use Spaze\SecurityTxt\Fetcher\SecurityTxtRedirects;
use Spaze\SecurityTxt\Fields\SecurityTxtContact;
use Spaze\SecurityTxt\Fields\SecurityTxtExpires;
use Spaze\SecurityTxt\Fields\SecurityTxtExpiresFactory;
use Spaze\SecurityTxt\Fields\SecurityTxtField;
use Spaze\SecurityTxt\Fields\SecurityTxtHiring;
use Spaze\SecurityTxt\Fields\SecurityTxtPolicy;
use Spaze\SecurityTxt\Json\SecurityTxtJsonValueFactory;
use Spaze\SecurityTxt\Parser\SplitProviders\SecurityTxtPregSplitProvider;
use Spaze\SecurityTxt\SecurityTxtPrintableValue;
use Spaze\SecurityTxt\Signature\Providers\SecurityTxtSignatureGnuPgProvider;
use Spaze\SecurityTxt\Signature\Providers\SecurityTxtSignatureProvider;
use Spaze\SecurityTxt\Signature\SecurityTxtSignature;
use Spaze\SecurityTxt\Signature\SecurityTxtSignatureErrorInfo;
use Spaze\SecurityTxt\Signature\SecurityTxtSignatureVerifySignatureInfo;
use Spaze\SecurityTxt\Validator\SecurityTxtValidator;
use Spaze\SecurityTxt\Violations\SecurityTxtAcknowledgmentsNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtBugBountyWrongCase;
use Spaze\SecurityTxt\Violations\SecurityTxtBugBountyWrongValue;
use Spaze\SecurityTxt\Violations\SecurityTxtByteOrderMark;
use Spaze\SecurityTxt\Violations\SecurityTxtContactNotHttps;
use Spaze\SecurityTxt\Violations\SecurityTxtContactNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtContentNotUtf8;
use Spaze\SecurityTxt\Violations\SecurityTxtContentTypeInvalid;
use Spaze\SecurityTxt\Violations\SecurityTxtContentTypeWrongCharset;
use Spaze\SecurityTxt\Violations\SecurityTxtCsafNotHttps;
use Spaze\SecurityTxt\Violations\SecurityTxtCsafWrongFile;
use Spaze\SecurityTxt\Violations\SecurityTxtExpired;
use Spaze\SecurityTxt\Violations\SecurityTxtExpiresOldFormat;
use Spaze\SecurityTxt\Violations\SecurityTxtExpiresTooLong;
use Spaze\SecurityTxt\Violations\SecurityTxtExpiresWrongFormat;
use Spaze\SecurityTxt\Violations\SecurityTxtFieldUriInWellKnown;
use Spaze\SecurityTxt\Violations\SecurityTxtFieldWhitespaceBeforeColon;
use Spaze\SecurityTxt\Violations\SecurityTxtFieldWrongSpaceAfterColon;
use Spaze\SecurityTxt\Violations\SecurityTxtFileLocationNotHttps;
use Spaze\SecurityTxt\Violations\SecurityTxtFileLocationNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtLineLeadingWhitespace;
use Spaze\SecurityTxt\Violations\SecurityTxtLineNeitherFieldNorComment;
use Spaze\SecurityTxt\Violations\SecurityTxtLineNoEol;
use Spaze\SecurityTxt\Violations\SecurityTxtLineNotUtf8;
use Spaze\SecurityTxt\Violations\SecurityTxtLineNulByte;
use Spaze\SecurityTxt\Violations\SecurityTxtLineWrongEol;
use Spaze\SecurityTxt\Violations\SecurityTxtMultipleBugBounty;
use Spaze\SecurityTxt\Violations\SecurityTxtMultipleExpires;
use Spaze\SecurityTxt\Violations\SecurityTxtMultiplePreferredLanguages;
use Spaze\SecurityTxt\Violations\SecurityTxtNoContact;
use Spaze\SecurityTxt\Violations\SecurityTxtNoExpires;
use Spaze\SecurityTxt\Violations\SecurityTxtPolicyNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtPossibelFieldTypo;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesCommonMistake;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesEmpty;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesSeparatorNotComma;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesWrongLanguageTags;
use Spaze\SecurityTxt\Violations\SecurityTxtSignatureExtensionNotLoaded;
use Spaze\SecurityTxt\Violations\SecurityTxtSignatureInvalid;
use Spaze\SecurityTxt\Violations\SecurityTxtSignedFileMalformed;
use Spaze\SecurityTxt\Violations\SecurityTxtSpecViolation;
use Spaze\SecurityTxt\Violations\SecurityTxtTopLevelPathOnly;
use Spaze\SecurityTxt\Violations\SecurityTxtUnknownField;
use Tester\Assert;
use Tester\TestCase;
use Uri\WhatWg\Url;
use function Spaze\SecurityTxt\Test\gnupgHomeDir;

require __DIR__ . '/../bootstrap.php';

final class SecurityTxtParserTest extends TestCase
{

	private SecurityTxtValidator $securityTxtValidator;
	private SecurityTxtExpiresFactory $securityTxtExpiresFactory;
	private SecurityTxtPregSplitProvider $securityTxtPregSplitProvider;
	private SecurityTxtSplitLines $securityTxtSplitLines;
	private SecurityTxtJsonValueFactory $securityTxtJsonValueFactory;
	private SecurityTxtParser $securityTxtParser;


	public function __construct()
	{
		$this->securityTxtValidator = new SecurityTxtValidator();
		$securityTxtSignatureGnuPgProvider = new SecurityTxtSignatureGnuPgProvider(gnupgHomeDir());
		$securityTxtSignature = new SecurityTxtSignature($securityTxtSignatureGnuPgProvider);
		$this->securityTxtExpiresFactory = new SecurityTxtExpiresFactory();
		$this->securityTxtPregSplitProvider = new SecurityTxtPregSplitProvider();
		$this->securityTxtSplitLines = new SecurityTxtSplitLines($this->securityTxtPregSplitProvider);
		$this->securityTxtJsonValueFactory = new SecurityTxtJsonValueFactory();
		$this->securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, $securityTxtSignature, $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
	}


	/**
	 * @return array<string, array{0:string, 1:bool, 2:array<int, list<class-string<SecurityTxtExpired>>>}>
	 */
	public function getExpiresField(): array
	{
		return [
			'expired' => ['-5 days', true, [2 => [SecurityTxtExpired::class]]],
			'not expired' => ['+37 days', false, []],
		];
	}


	public function testParseStringByteOrderMark(): void
	{
		$expires = new DateTimeImmutable('+2 months')->format(SecurityTxtExpires::FORMAT);
		$parseResult = $this->securityTxtParser->parseString("\u{FEFF}Contact: https://example.com/\nExpires: {$expires}\n");
		Assert::equal([1 => [new SecurityTxtByteOrderMark()]], $parseResult->getLineErrors());
		Assert::same([], $parseResult->getLineWarnings());
		Assert::same([], $parseResult->getFileErrors());
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		Assert::same([], $this->securityTxtParser->parseString("Contact: https://example.com/\n# A\u{FEFF}B\nExpires: {$expires}\n")->getLineErrors());
	}


	/**
	 * @param array<int, list<class-string<SecurityTxtExpired>>> $errors
	 * @dataProvider getExpiresField
	 */
	public function testParseStringExpiresField(string $fieldValue, bool $isExpired, array $errors): void
	{
		$contents = "Contact: https://example.com/\nExpires: " . (new DateTime($fieldValue))->format(SecurityTxtExpires::FORMAT) . "\nHiring: https://com.example\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::same($isExpired, $parseResult->getSecurityTxt()->getExpires()?->isExpired());
		Assert::same($isExpired, $parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		foreach ($parseResult->getLineErrors() as $lineNumber => $lineErrors) {
			foreach ($lineErrors as $key => $lineError) {
				Assert::type($errors[$lineNumber][$key], $lineError);
			}
		}
	}


	public function testParseStringExpiresFieldRfc3339(): void
	{
		$year = (int)date('Y') + 1;
		$expected = [
			"{$year}-03-04T05:06:07Z" => [],
			"{$year}-03-04t05:06:07z" => [],
			"{$year}-03-04T05:06:07.5Z" => [],
			"{$year}-03-04T05:06:07.123456+01:00" => [],
			"{$year}-03-04T05:06:07.1234567890-00:00" => [],
			"{$year}-03-04T05:06:07+0100" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04T05:06:07+01" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04T05:06:07UTC" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04T05:06:07Europe/Prague" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04T05:06:07 Z" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04T05:06:07.Z" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04 05:06:07Z" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-3-04T05:06:07Z" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-4T05:06:07Z" => [SecurityTxtExpiresWrongFormat::class],
			"{$year}-03-04T5:06:07Z" => [SecurityTxtExpiresWrongFormat::class],
			substr((string)$year, 2) . '-03-04T05:06:07Z' => [SecurityTxtExpiresWrongFormat::class],
			"1{$year}-03-04T05:06:07Z" => [SecurityTxtExpiresWrongFormat::class],
			"x{$year}-03-04T05:06:07Z" => [SecurityTxtExpiresWrongFormat::class],
		];
		$errors = [];
		foreach (array_keys($expected) as $value) {
			$parseResult = $this->securityTxtParser->parseString("Contact: https://example.com/\nExpires: {$value}\n");
			$errors[$value] = array_map(fn(SecurityTxtSpecViolation $error): string => $error::class, $parseResult->getLineErrors()[2] ?? []);
		}
		Assert::same($expected, $errors);
	}


	/**
	 * A date or a time that doesn't exist, or a day of the week that isn't the date's, is refused, and the date PHP would roll it over or move it to is neither suggested nor kept
	 */
	public function testParseStringExpiresFieldNoSuchDate(): void
	{
		$year = (int)date('Y') + 1;
		while (checkdate(2, 29, $year)) {
			$year++;
		}
		$values = [
			'-02-28T00:00:00Z',
			'-02-29T00:00:00Z',
			'-02-30T00:00:00Z',
			'-04-31T00:00:00Z',
			'-13-01T00:00:00Z',
			'-00-10T00:00:00Z',
			'-01-00T00:00:00Z',
			'-01-01T24:00:00Z',
			'-01-01T25:00:00Z',
			'-01-01T00:60:00Z',
			'-01-01T00:00:61Z',
			'-01-01T23:59:60Z',
			'-01-02T00:00:00+23:59',
			'-01-02T00:00:00+24:00',
			'-01-02T00:00:00-01:60',
		];
		$results = [];
		foreach ($values as $value) {
			$parseResult = $this->securityTxtParser->parseString("Contact: https://example.com/\nExpires: {$year}{$value}\n");
			$results[$value] = [
				array_map(fn(SecurityTxtSpecViolation $error): array => [$error::class, $error->getCorrectValue()], $parseResult->getLineErrors()[2] ?? []),
				$parseResult->getSecurityTxt()->getExpires()?->getValue(),
			];
		}
		$dayOfWeek = new DateTimeImmutable("{$year}-01-01")->format('D');
		$otherDayOfWeek = new DateTimeImmutable("{$year}-01-02")->format('D');
		$values = [
			'RFC 5322' => "{$dayOfWeek}, 01 Jan {$year} 00:00:00 +0000",
			'RFC 5322 February 30' => "30 Feb {$year} 00:00:00 +0000",
			'RFC 5322 another day of the week' => "{$otherDayOfWeek}, 01 Jan {$year} 00:00:00 +0000",
			'another day of the week' => "{$otherDayOfWeek} {$year}-01-01 00:00:00",
			'a timestamp' => '@' . new DateTimeImmutable("{$year}-01-02 00:00:00 +0000")->getTimestamp(),
			'a week date' => new DateTimeImmutable("{$year}-01-02")->format('o-\\WW-N'),
		];
		foreach ($values as $key => $value) {
			$parseResult = $this->securityTxtParser->parseString("Contact: https://example.com/\nExpires: {$value}\n");
			$results[$key] = [
				array_map(fn(SecurityTxtSpecViolation $error): array => [$error::class, $error->getCorrectValue()], $parseResult->getLineErrors()[2] ?? []),
				$parseResult->getSecurityTxt()->getExpires()?->getValue(),
			];
		}
		$wrongFormat = [[[SecurityTxtExpiresWrongFormat::class, new SecurityTxtExpiresWrongFormat()->getCorrectValue()]], null];
		$weekDate = new DateTimeImmutable("{$year}-01-02")->format(SecurityTxtExpires::FORMAT);
		Assert::same([
			'-02-28T00:00:00Z' => [[], "{$year}-02-28T00:00:00+00:00"],
			'-02-29T00:00:00Z' => $wrongFormat,
			'-02-30T00:00:00Z' => $wrongFormat,
			'-04-31T00:00:00Z' => $wrongFormat,
			'-13-01T00:00:00Z' => $wrongFormat,
			'-00-10T00:00:00Z' => $wrongFormat,
			'-01-00T00:00:00Z' => $wrongFormat,
			'-01-01T24:00:00Z' => $wrongFormat,
			'-01-01T25:00:00Z' => $wrongFormat,
			'-01-01T00:60:00Z' => $wrongFormat,
			'-01-01T00:00:61Z' => $wrongFormat,
			'-01-01T23:59:60Z' => [[], "{$year}-01-02T00:00:00+00:00"],
			'-01-02T00:00:00+23:59' => [[], "{$year}-01-02T00:00:00+23:59"],
			'-01-02T00:00:00+24:00' => $wrongFormat,
			'-01-02T00:00:00-01:60' => $wrongFormat,
			'RFC 5322' => [[[SecurityTxtExpiresOldFormat::class, "{$year}-01-01T00:00:00+00:00"]], "{$year}-01-01T00:00:00+00:00"],
			'RFC 5322 February 30' => $wrongFormat,
			'RFC 5322 another day of the week' => $wrongFormat,
			'another day of the week' => $wrongFormat,
			'a timestamp' => [[[SecurityTxtExpiresWrongFormat::class, "{$year}-01-02T00:00:00+00:00"]], "{$year}-01-02T00:00:00+00:00"],
			'a week date' => [[[SecurityTxtExpiresWrongFormat::class, $weekDate]], $weekDate],
		], $results);
	}


	public function testParseStringExpiresFieldWrongFormat(): void
	{
		$contents = "Expires: 4020-10-05 03:21:00 Europe/Prague\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		/** @var SecurityTxtExpiresWrongFormat $expiresError */
		$expiresError = $parseResult->getLineErrors()[1][0];
		Assert::type(SecurityTxtExpiresWrongFormat::class, $expiresError);
		Assert::same('4020-10-05T03:21:00+02:00', $expiresError->getCorrectValue());
		Assert::true($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
		Assert::type(SecurityTxtExpiresTooLong::class, $parseResult->getLineWarnings()[1][0]);
	}


	public function testParseStringLineWithNulByte(): void
	{
		$reported = [];
		$lines = [
			"Expires: x\0y",
			"Expires: x\0\0y",
			"Expires: 2030-01-01T00:00:00.000Z\0garbage",
			"Expires : 2030-01-01\0T00:00:00+00:00",
			"\0",
			"\0Contact: https://example.com/",
			"# A comment\0",
			"Cont\0act: https://example.com/",
			"Contact: https://example.com/\0\r",
		];
		foreach ($lines as $line) {
			$lineErrors = $this->securityTxtParser->parseString("{$line}\n")->getLineErrors();
			$reported[$line] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation->getMessage(), $lineErrors[1] ?? []);
		}
		Assert::same([
			"Expires: x\0y" => ['The line (Expires: x%00y) contains a NUL byte', 'The format of the value of the Expires field is wrong'],
			"Expires: x\0\0y" => ['The line (Expires: x%00%00y) contains a NUL byte', 'The format of the value of the Expires field is wrong'],
			"Expires: 2030-01-01T00:00:00.000Z\0garbage" => ['The line (Expires: 2030-01-01T00:00:00.000Z%00garbage) contains a NUL byte', 'The format of the value of the Expires field is wrong'],
			"Expires : 2030-01-01\0T00:00:00+00:00" => [
				'The line (Expires : 2030-01-01%00T00:00:00+00:00) contains a NUL byte',
				'The line (Expires : 2030-01-01T00:00:00+00:00) has whitespace between the field name and the colon',
			],
			"\0" => ['The line (%00) contains a NUL byte'],
			"\0Contact: https://example.com/" => ['The line (%00Contact: https://example.com/) contains a NUL byte'],
			"# A comment\0" => ['The line (# A comment%00) contains a NUL byte'],
			"Cont\0act: https://example.com/" => ['The line (Cont%00act: https://example.com/) contains a NUL byte'],
			"Contact: https://example.com/\0\r" => ['The line (Contact: https://example.com/%00) contains a NUL byte'],
		], $reported);
	}


	public function testParseStringLineWithControlCharacter(): void
	{
		$reported = [];
		$lines = [
			"# a\x01b",
			"Hiring: https://example.com/\x7Fjobs",
			"Policy: https://example.com/\u{85}",
			"Expires: x\x1By",
			"\x01",
			"\x0BContact: https://example.com/",
			"Contact: https://example.com/\x0B",
			"\x0CContact: https://example.com/",
			"Contact: https://example.com/\x0C",
			"\x0BContact: https://example.com/\x01",
			"Contact\x0B: https://example.com/",
			"# a\x0Bb",
			"# a:\x0Bb",
			"X-Foo:\x0Bbar",
			"# a\tb",
			"# a\x08b",
			"# a\x0Eb",
			"# a\x1Fb",
			"# a\u{80}b",
			"# a\u{9F}b",
			"# a\u{A0}b",
			"\x01 # a",
			"\tContact: https://example.com/",
		];
		foreach ($lines as $line) {
			$lineErrors = $this->securityTxtParser->parseString("{$line}\n")->getLineErrors();
			$reported[$line] = array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation->getMessage(), $violation->getCorrectValue()], $lineErrors[1] ?? []);
		}
		Assert::same([
			"# a\x01b" => [['The line (# a%01b) contains a control character', '# ab']],
			"Hiring: https://example.com/\x7Fjobs" => [['The line (Hiring: https://example.com/%7Fjobs) contains a control character', 'Hiring: https://example.com/jobs']],
			"Policy: https://example.com/\u{85}" => [['The line (Policy: https://example.com/%C2%85) contains a control character', 'Policy: https://example.com/']],
			"Expires: x\x1By" => [['The line (Expires: x%1By) contains a control character', 'Expires: xy'], ['The format of the value of the Expires field is wrong', new SecurityTxtExpiresWrongFormat(null)->getCorrectValue()]],
			"\x01" => [['The line (%01) contains a control character', null]],
			"\x0BContact: https://example.com/" => [['The line (%0BContact: https://example.com/) starts with whitespace', 'Contact: https://example.com/']],
			"Contact: https://example.com/\x0B" => [['The line (Contact: https://example.com/%0B) ends with whitespace other than spaces and tabs', 'Contact: https://example.com/']],
			"\x0CContact: https://example.com/" => [['The line (%0CContact: https://example.com/) starts with whitespace', 'Contact: https://example.com/']],
			"Contact: https://example.com/\x0C" => [['The line (Contact: https://example.com/%0C) ends with whitespace other than spaces and tabs', 'Contact: https://example.com/']],
			"\x0BContact: https://example.com/\x01" => [['The line (%0BContact: https://example.com/%01) contains a control character', 'Contact: https://example.com/']],
			"Contact\x0B: https://example.com/" => [['The line (Contact%0B: https://example.com/) contains a control character', 'Contact: https://example.com/']],
			"# a\x0Bb" => [['The line (# a%0Bb) contains a control character', '# ab']],
			"# a:\x0Bb" => [['The line (# a:%0Bb) contains a control character', '# a:b']],
			"X-Foo:\x0Bbar" => [['The line (X-Foo:%0Bbar) contains a control character', 'X-Foo:bar']],
			"# a\tb" => [],
			"# a\x08b" => [['The line (# a%08b) contains a control character', '# ab']],
			"# a\x0Eb" => [['The line (# a%0Eb) contains a control character', '# ab']],
			"# a\x1Fb" => [['The line (# a%1Fb) contains a control character', '# ab']],
			"# a\u{80}b" => [['The line (# a%C2%80b) contains a control character', '# ab']],
			"# a\u{9F}b" => [['The line (# a%C2%9Fb) contains a control character', '# ab']],
			"# a\u{A0}b" => [],
			"\x01 # a" => [['The line (%01 # a) contains a control character', '# a'], ['The line ( # a) starts with whitespace', '# a']],
			"\tContact: https://example.com/" => [["The line (\u{2192}Contact: https://example.com/) starts with whitespace", 'Contact: https://example.com/']],
		], $reported);
	}


	public function testParseStringLineNeitherFieldNorComment(): void
	{
		$reported = [];
		$lines = [
			'Please report issues to our team',
			"\u{A0}\u{A0}",
			'<html><body>',
			'Report to: security@example.com',
			':security@example.com',
			"Kontakt\u{E9}: security@example.com",
			"X\tFoo: bar",
			'Contact https://example.com/',
			'contact security@example.com',
			"Contact\thttps://example.com/",
			'Contacts https://example.com/',
			'Acknowledgments https://example.com/',
			'Preferred-Languages en:cs',
			'Expires 2027-03-04T05:06:07Z',
			'Report to : security@example.com',
			'Contact Us: mailto:security@example.com',
			'Cont act: https://example.com/',
			'X-Foo: bar',
			'!X~: bar',
			'Signature: https://example.com/.well-known/security.txt.sig',
			'signature:',
			'Signatures: https://example.com/security.txt.sig',
			'# Report to: security@example.com',
			'',
		];
		foreach ($lines as $line) {
			$parseResult = $this->securityTxtParser->parseString("{$line}\n");
			$reported[$line] = [
				...array_map(fn(SecurityTxtSpecViolation $violation): array => ['error', $violation->getMessage(), $violation->getCorrectValue()], $parseResult->getLineErrors()[1] ?? []),
				...array_map(fn(SecurityTxtSpecViolation $violation): array => ['warning', $violation->getMessage(), $violation->getCorrectValue()], $parseResult->getLineWarnings()[1] ?? []),
			];
		}
		Assert::same([
			'Please report issues to our team' => [['error', 'The line (Please report issues to our team) is neither a field nor a comment', '# Please report issues to our team']],
			"\u{A0}\u{A0}" => [['error', 'The line (%C2%A0%C2%A0) is neither a field nor a comment', "# \u{A0}\u{A0}"]],
			'<html><body>' => [['error', 'The line (<html><body>) is neither a field nor a comment', '# <html><body>']],
			'Report to: security@example.com' => [['error', 'The line (Report to: security@example.com) is neither a field nor a comment', '# Report to: security@example.com']],
			':security@example.com' => [['error', 'The line (:security@example.com) is neither a field nor a comment', '# :security@example.com']],
			"Kontakt\u{E9}: security@example.com" => [['error', 'The line (Kontakt%C3%A9: security@example.com) is neither a field nor a comment', "# Kontakt\u{E9}: security@example.com"]],
			"X\tFoo: bar" => [['error', "The line (X\u{2192}Foo: bar) is neither a field nor a comment", "# X\tFoo: bar"]],
			'Contact https://example.com/' => [['error', 'The line (Contact https://example.com/) is neither a field nor a comment', 'Contact: https://example.com/']],
			'contact security@example.com' => [['error', 'The line (contact security@example.com) is neither a field nor a comment', 'Contact: security@example.com']],
			"Contact\thttps://example.com/" => [['error', "The line (Contact\u{2192}https://example.com/) is neither a field nor a comment", 'Contact: https://example.com/']],
			'Contacts https://example.com/' => [['error', 'The line (Contacts https://example.com/) is neither a field nor a comment', '# Contacts https://example.com/']],
			'Acknowledgments https://example.com/' => [['error', 'The line (Acknowledgments https://example.com/) is neither a field nor a comment', 'Acknowledgments: https://example.com/']],
			'Preferred-Languages en:cs' => [['error', 'The line (Preferred-Languages en:cs) is neither a field nor a comment', 'Preferred-Languages: en:cs']],
			'Expires 2027-03-04T05:06:07Z' => [['error', 'The line (Expires 2027-03-04T05:06:07Z) is neither a field nor a comment', 'Expires: 2027-03-04T05:06:07Z']],
			'Report to : security@example.com' => [['error', 'The line (Report to : security@example.com) is neither a field nor a comment', '# Report to : security@example.com']],
			'Contact Us: mailto:security@example.com' => [['warning', 'Field Contact Us may be a typo, did you mean Contact?', 'Contact: mailto:security@example.com']],
			'Cont act: https://example.com/' => [['warning', 'Field Cont act may be a typo, did you mean Contact?', 'Contact: https://example.com/']],
			'X-Foo: bar' => [['warning', 'Field X-Foo is unknown, researchers ignore fields they don\'t support', '# X-Foo: bar']],
			'!X~: bar' => [['warning', 'Field !X~ is unknown, researchers ignore fields they don\'t support', '# !X~: bar']],
			'Signature: https://example.com/.well-known/security.txt.sig' => [['warning', 'Field Signature was removed in draft-foudil-securitytxt-05, the file itself is signed with an OpenPGP cleartext signature instead', null]],
			'signature:' => [['warning', 'Field signature was removed in draft-foudil-securitytxt-05, the file itself is signed with an OpenPGP cleartext signature instead', null]],
			'Signatures: https://example.com/security.txt.sig' => [['warning', 'Field Signatures is unknown, researchers ignore fields they don\'t support', '# Signatures: https://example.com/security.txt.sig']],
			'# Report to: security@example.com' => [],
			'' => [],
		], $reported);
		Assert::same('Put a colon after the Contact field name', $this->securityTxtParser->parseString("Contact https://example.com/\n")->getLineErrors()[1][0]->getHowToFix());
		Assert::same("Remove the Signature field, and sign the file with an OpenPGP cleartext signature if it isn't signed already", $this->securityTxtParser->parseString("Signature: https://example.com/.well-known/security.txt.sig\n")->getLineWarnings()[1][0]->getHowToFix());
		$unknown = $this->securityTxtParser->parseString("X-Foo: bar\n")->getLineWarnings()[1][0];
		$removed = $this->securityTxtParser->parseString("Signature: https://example.com/.well-known/security.txt.sig\n")->getLineWarnings()[1][0];
		Assert::same([
			"The X-Foo field can stay, but if it's meant for researchers, use a registered field, or turn it into a comment",
			null,
			'2.4',
			['class' => SecurityTxtUnknownField::class, 'params' => ['X-Foo', 'X-Foo: bar']],
		], [$unknown->getHowToFix(), $unknown->getSince(), $unknown->getSpecSection(), $unknown->jsonSerialize()]);
		Assert::same(
			['draft-foudil-securitytxt-05', '2.3', ['class' => SecurityTxtUnknownField::class, 'params' => ['Signature', 'Signature: https://example.com/.well-known/security.txt.sig', 'signature']]],
			[$removed->getSince(), $removed->getSpecSection(), $removed->jsonSerialize()],
		);
		Assert::null($this->securityTxtParser->parseString("Expires\n")->getLineErrors()[1][0]->getCorrectValue());
	}


	public function testParseStringUnicodeSpace(): void
	{
		$reported = [];
		$lines = [
			"\u{A0}Contact: https://example.com/",
			"\u{A0}\u{A0}Contact: https://example.com/",
			" \u{A0}Contact: https://example.com/",
			"\u{3000}Policy: https://example.com/policy",
			"\u{1680}Policy: https://example.com/policy",
			"\u{202F}Policy: https://example.com/policy",
			"\u{FEFF}Hiring: https://example.com/jobs",
			"\u{200B}# a comment",
			"\u{A0}X-Foo: bar",
			"\u{A0}\u{A0}",
			"Contact\u{A0}: https://example.com/",
			"Contact:\u{A0}https://example.com/",
			"Contact: \u{A0}https://example.com/",
			"CSAF:\u{A0}https://example.com/provider-metadata.json",
			"Con\u{A0}tact: https://example.com/",
			"Contact Us:\u{A0}mailto:security@example.com",
			"Contact\u{A0}https://example.com/",
			"Contact \u{A0}https://example.com/",
			"Preferred-Languages\u{A0}en:cs",
			"Contact\u{A0}security@example.com",
			"# a\u{A0}b",
		];
		foreach ($lines as $line) {
			$parseResult = $this->securityTxtParser->parseString("# The line before\n{$line}\n");
			$reported[$line] = [
				...array_map(fn(SecurityTxtSpecViolation $violation): array => ['error', $violation->getMessage(), $violation->getCorrectValue()], $parseResult->getLineErrors()[2] ?? []),
				...array_map(fn(SecurityTxtSpecViolation $violation): array => ['warning', $violation->getMessage(), $violation->getCorrectValue()], $parseResult->getLineWarnings()[2] ?? []),
			];
		}
		Assert::same([
			"\u{A0}Contact: https://example.com/" => [['error', 'The line (%C2%A0Contact: https://example.com/) starts with whitespace', 'Contact: https://example.com/']],
			"\u{A0}\u{A0}Contact: https://example.com/" => [['error', 'The line (%C2%A0%C2%A0Contact: https://example.com/) starts with whitespace', 'Contact: https://example.com/']],
			" \u{A0}Contact: https://example.com/" => [['error', 'The line ( %C2%A0Contact: https://example.com/) starts with whitespace', 'Contact: https://example.com/']],
			"\u{3000}Policy: https://example.com/policy" => [['error', 'The line (%E3%80%80Policy: https://example.com/policy) starts with whitespace', 'Policy: https://example.com/policy']],
			"\u{1680}Policy: https://example.com/policy" => [['error', 'The line (%E1%9A%80Policy: https://example.com/policy) starts with whitespace', 'Policy: https://example.com/policy']],
			"\u{202F}Policy: https://example.com/policy" => [['error', 'The line (%E2%80%AFPolicy: https://example.com/policy) starts with whitespace', 'Policy: https://example.com/policy']],
			"\u{FEFF}Hiring: https://example.com/jobs" => [['error', 'The line (%EF%BB%BFHiring: https://example.com/jobs) starts with whitespace', 'Hiring: https://example.com/jobs']],
			"\u{200B}# a comment" => [['error', 'The line (%E2%80%8B# a comment) starts with whitespace', '# a comment']],
			"\u{A0}X-Foo: bar" => [['error', 'The line (%C2%A0X-Foo: bar) starts with whitespace', 'X-Foo: bar'], ['warning', 'Field X-Foo is unknown, researchers ignore fields they don\'t support', '# X-Foo: bar']],
			"\u{A0}\u{A0}" => [['error', 'The line (%C2%A0%C2%A0) is neither a field nor a comment', "# \u{A0}\u{A0}"]],
			"Contact\u{A0}: https://example.com/" => [['error', 'The line (Contact%C2%A0: https://example.com/) has whitespace between the field name and the colon', 'Contact: https://example.com/']],
			"Contact:\u{A0}https://example.com/" => [['error', 'The line (Contact:%C2%A0https://example.com/) should have one space between the colon and the value', 'Contact: https://example.com/']],
			"Contact: \u{A0}https://example.com/" => [['error', 'The line (Contact: %C2%A0https://example.com/) should have one space between the colon and the value', 'Contact: https://example.com/']],
			"CSAF:\u{A0}https://example.com/provider-metadata.json" => [['error', 'The line (CSAF:%C2%A0https://example.com/provider-metadata.json) should have one space between the colon and the value', 'CSAF: https://example.com/provider-metadata.json']],
			"Con\u{A0}tact: https://example.com/" => [['warning', 'Field Con%C2%A0tact may be a typo, did you mean Contact?', 'Contact: https://example.com/']],
			"Contact Us:\u{A0}mailto:security@example.com" => [['warning', 'Field Contact Us may be a typo, did you mean Contact?', 'Contact: mailto:security@example.com']],
			"Contact\u{A0}https://example.com/" => [['error', 'The line (Contact%C2%A0https://example.com/) is neither a field nor a comment', 'Contact: https://example.com/']],
			"Contact \u{A0}https://example.com/" => [['error', 'The line (Contact %C2%A0https://example.com/) is neither a field nor a comment', 'Contact: https://example.com/']],
			"Preferred-Languages\u{A0}en:cs" => [['error', 'The line (Preferred-Languages%C2%A0en:cs) is neither a field nor a comment', 'Preferred-Languages: en:cs']],
			"Contact\u{A0}security@example.com" => [['error', 'The line (Contact%C2%A0security@example.com) is neither a field nor a comment', 'Contact: security@example.com']],
			"# a\u{A0}b" => [],
		], $reported);
		$parseResult = $this->securityTxtParser->parseString("\u{A0}Contact: https://example.com/\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n");
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		Assert::same([], $parseResult->getFileErrors());
	}


	public function testParseStringTypoValue(): void
	{
		$lines = [
			'Acknowledgement: https://example.com/thanks',
			'Acknowledgement: /thanks',
			'Acknowledgements:',
			'Contacts: security@example.com',
			'Contacts: http://example.com/report',
			'Contacts: https://example.com/Contacts',
			'Contactt:https://example.com/',
			"Contactt:\u{A0}https://example.com/",
			'CSAFF: https://example.com/csaf.json',
			'Expire: 2027-03-04',
			'Expire: 2020-01-02T03:04:05Z',
			'Preferred-Language: en cs',
			'BugBounty: true',
		];
		$reported = [];
		foreach ($lines as $line) {
			$parseResult = $this->securityTxtParser->parseString("{$line}\n");
			Assert::same([], $parseResult->getLineErrors());
			$reported[$line] = array_map(function (SecurityTxtSpecViolation $violation): array {
				$correctValue = $violation->getCorrectValue();
				return [$violation::class, $correctValue instanceof Url ? $correctValue->toUnicodeString() : $correctValue];
			}, $parseResult->getLineWarnings()[1] ?? []);
		}
		Assert::same([
			'Acknowledgement: https://example.com/thanks' => [[SecurityTxtPossibelFieldTypo::class, 'Acknowledgments: https://example.com/thanks']],
			'Acknowledgement: /thanks' => [[SecurityTxtPossibelFieldTypo::class, 'Acknowledgments: /thanks'], [SecurityTxtAcknowledgmentsNotUri::class, null]],
			'Acknowledgements:' => [[SecurityTxtPossibelFieldTypo::class, 'Acknowledgments: '], [SecurityTxtAcknowledgmentsNotUri::class, null]],
			'Contacts: security@example.com' => [[SecurityTxtPossibelFieldTypo::class, 'Contact: security@example.com'], [SecurityTxtContactNotUri::class, 'mailto:security@example.com']],
			'Contacts: http://example.com/report' => [[SecurityTxtPossibelFieldTypo::class, 'Contact: http://example.com/report'], [SecurityTxtContactNotHttps::class, 'https://example.com/report']],
			'Contacts: https://example.com/Contacts' => [[SecurityTxtPossibelFieldTypo::class, 'Contact: https://example.com/Contacts']],
			'Contactt:https://example.com/' => [[SecurityTxtPossibelFieldTypo::class, 'Contact: https://example.com/']],
			"Contactt:\u{A0}https://example.com/" => [[SecurityTxtPossibelFieldTypo::class, 'Contact: https://example.com/']],
			'CSAFF: https://example.com/csaf.json' => [[SecurityTxtPossibelFieldTypo::class, 'CSAF: https://example.com/csaf.json'], [SecurityTxtCsafWrongFile::class, null]],
			'Expire: 2027-03-04' => [[SecurityTxtPossibelFieldTypo::class, 'Expires: 2027-03-04'], [SecurityTxtExpiresWrongFormat::class, '2027-03-04T00:00:00+00:00']],
			'Expire: 2020-01-02T03:04:05Z' => [[SecurityTxtPossibelFieldTypo::class, 'Expires: 2020-01-02T03:04:05Z']],
			'Preferred-Language: en cs' => [[SecurityTxtPossibelFieldTypo::class, 'Preferred-Languages: en cs'], [SecurityTxtPreferredLanguagesWrongLanguageTags::class, null]],
			'BugBounty: true' => [[SecurityTxtPossibelFieldTypo::class, 'Bug-Bounty: true'], [SecurityTxtBugBountyWrongCase::class, 'True']],
		], $reported);
		$expires = new DateTimeImmutable('+2 months')->format(SecurityTxtExpires::FORMAT);
		$parseResult = $this->securityTxtParser->parseString("Contact: https://example.com/\nExpires: {$expires}\nExpire: 2020-01-02T03:04:05Z\nExpires: {$expires}\nAcknowledgement: /thanks\n");
		Assert::same([4 => [SecurityTxtMultipleExpires::class]], array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations), $parseResult->getLineErrors()));
		Assert::same([], $parseResult->getSecurityTxt()->getAcknowledgments());
		Assert::same($expires, $parseResult->getSecurityTxt()->getExpires()?->getValue());
		$multiple = [];
		foreach (["Bug-Bounty: True\nBugBounty: True\nBug-Bounty: False\n", "Preferred-Languages: en\nPreferred-Language: cs\nPreferred-Languages: de\n"] as $contents) {
			$multiple[] = array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations), $this->securityTxtParser->parseString($contents)->getLineErrors());
		}
		Assert::same([[3 => [SecurityTxtMultipleBugBounty::class]], [3 => [SecurityTxtMultiplePreferredLanguages::class]]], $multiple);
	}


	public function testParseStringPathSuggestedOnTheFileLocation(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Policy: /security-policy\n", 'https://www.example.com/.well-known/security.txt');
		$correctValue = $parseResult->getLineErrors()[1][0]->getCorrectValue();
		Assert::type(Url::class, $correctValue);
		assert($correctValue instanceof Url);
		Assert::same('https://www.example.com/security-policy', $correctValue->toUnicodeString());
		$correctValue = $this->securityTxtParser->parseString("Acknowledgement: /thanks\n", 'https://www.example.com/.well-known/security.txt')->getLineWarnings()[1][1]->getCorrectValue();
		assert($correctValue instanceof Url);
		Assert::same('https://www.example.com/thanks', $correctValue->toUnicodeString());
	}


	public function testParseStringUriInWellKnown(): void
	{
		$contents = implode("\n", [
			'Contact: https://example.com/.well-known/report',
			'Encryption: https://example.com/.well-known/key.asc',
			'Acknowledgments: https://example.com/.well-known/thanks.html',
			'Policy: https://example.com/.well-known/policy.html',
			'Hiring: https://example.com/.well-known/jobs.html',
			'Canonical: https://example.com/.well-known/security.txt',
			'CSAF: https://example.com/.well-known/csaf/provider-metadata.json',
			'Acknowledgement: /.well-known/thanks.html',
			'Contact: example.com/.well-known/report',
			'Policy: <https://example.com/.well-known/policy.html>',
			'Policy: https://example.com/policy.html',
		]) . "\n";
		$parseResult = $this->securityTxtParser->parseString($contents, 'https://example.com/.well-known/security.txt');
		Assert::same(
			[9 => [SecurityTxtContactNotUri::class], 10 => [SecurityTxtPolicyNotUri::class]],
			array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations), $parseResult->getLineErrors()),
		);
		$warnings = array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation instanceof SecurityTxtFieldUriInWellKnown ? $violation->getMessage() : $violation::class, $violations), $parseResult->getLineWarnings());
		$wellKnown = fn(string $field, string $uri): string => "The {$field} value ({$uri}) points under the /.well-known/ path, where only the names registered with IANA can be used";
		Assert::same([
			1 => [$wellKnown('Contact', 'https://example.com/.well-known/report')],
			2 => [$wellKnown('Encryption', 'https://example.com/.well-known/key.asc')],
			3 => [$wellKnown('Acknowledgments', 'https://example.com/.well-known/thanks.html')],
			4 => [$wellKnown('Policy', 'https://example.com/.well-known/policy.html')],
			5 => [$wellKnown('Hiring', 'https://example.com/.well-known/jobs.html')],
			8 => [SecurityTxtPossibelFieldTypo::class, SecurityTxtAcknowledgmentsNotUri::class, $wellKnown('Acknowledgments', '/.well-known/thanks.html')],
			9 => [$wellKnown('Contact', 'example.com/.well-known/report')],
			10 => [$wellKnown('Policy', '<https://example.com/.well-known/policy.html>')],
		], $warnings);
		// What isn't a URI is warned about when the URI suggested for it points there, here the path on the host the file came from
		$correctValue = $parseResult->getLineWarnings()[8][1]->getCorrectValue();
		assert($correctValue instanceof Url);
		Assert::same('https://example.com/.well-known/thanks.html', $correctValue->toUnicodeString());
		Assert::same(['https://example.com/.well-known/policy.html', '<https://example.com/.well-known/policy.html>', 'https://example.com/policy.html'], array_map(fn(SecurityTxtPolicy $policy): string => $policy->getUri(), $parseResult->getSecurityTxt()->getPolicy()));
	}


	public function testParseStringLineWithNulByteIsStillParsed(): void
	{
		$parseResult = $this->securityTxtParser->parseString(" Cont\0act: https://example.com/\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n");
		Assert::count(1, $parseResult->getSecurityTxt()->getContact());
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		$correctValues = array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation::class, $violation->getCorrectValue()], $parseResult->getLineErrors()[1]);
		Assert::same([
			[SecurityTxtLineNulByte::class, 'Contact: https://example.com/'],
			[SecurityTxtLineLeadingWhitespace::class, 'Contact: https://example.com/'],
		], $correctValues);
		Assert::null($this->securityTxtParser->parseString("\0\n")->getLineErrors()[1][0]->getCorrectValue());
		Assert::same('Contact: https://example.com/', $this->securityTxtParser->parseString("Contact: https://example.com/ \0\n")->getLineErrors()[1][0]->getCorrectValue());
		Assert::false($parseResult->isValid());
	}


	public function testParseStringSignatureIsVerifiedOverTheFileAsServed(): void
	{
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$contents = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: https://exa\x00mple.com/\n-----BEGIN PGP SIGNATURE-----\n\niAEE\n-----END PGP SIGNATURE-----\n";
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::same([$contents], $verified);
		Assert::same([4 => [SecurityTxtLineNulByte::class]], array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations), $parseResult->getLineErrors()));
	}


	public function testParseStringNulByteOnTheSignatureFramingIsReported(): void
	{
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$contents = "-----BEGIN PGP SIGNED\x00 MESSAGE-----\nHash: SHA\x00512\n\x00\nContact: https://exa\x00mple.com/\n-----BEGIN PGP\x00 SIGNATURE-----\nComment: c\n\nfake\x00\n-----END PGP\x00 SIGNATURE-----\nHiring: https://example.com/\n";
		$parseResult = $securityTxtParser->parseString($contents);
		$reported = [];
		foreach ($parseResult->getLineErrors() as $lineNumber => $violations) {
			$reported[$lineNumber] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations);
		}
		Assert::same([], $verified);
		Assert::same([
			1 => [SecurityTxtLineNulByte::class, SecurityTxtSignedFileMalformed::class],
			2 => [SecurityTxtLineNulByte::class],
			3 => [SecurityTxtLineNulByte::class],
			4 => [SecurityTxtLineNulByte::class],
			5 => [SecurityTxtLineNulByte::class],
			8 => [SecurityTxtLineNulByte::class],
			9 => [SecurityTxtLineNulByte::class],
		], $reported);
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
	}


	/**
	 * @return list<array{0:string, 1:int, 2:int}>
	 */
	public function getUnknownFormats(): array
	{
		return [
			['+3 weeks', 20, 22],
			['±3 days', 364, 366],
			['next Monday', 0, 7],
		];
	}


	/**
	 * @dataProvider getUnknownFormats
	 */
	public function testParseStringExpiresFieldWrongUnknownFormat(string $expires, int $minDays, int $maxDays): void
	{
		$contents = "Expires: {$expires}\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		/** @var SecurityTxtExpiresWrongFormat $expiresError */
		$expiresError = $parseResult->getLineErrors()[1][0];
		Assert::type(SecurityTxtExpiresWrongFormat::class, $expiresError);
		$correctValue = $expiresError->getCorrectValue();
		assert(is_string($correctValue));
		$correctExpires = DateTimeImmutable::createFromFormat(SecurityTxtExpires::FORMAT, $correctValue);
		assert($correctExpires instanceof DateTimeImmutable);
		$days = $correctExpires->diff(new DateTimeImmutable())->days;
		Assert::true($minDays <= $days && $days <= $maxDays, "Should be ±{$days} days ({$minDays} <= {$days} <= {$maxDays})");
	}


	public function testParseStringExpiresFieldOldFormat(): void
	{
		$expires = new DateTimeImmutable('+3 months midnight -1 second +00:00');
		$contents = 'Expires: ' . $expires->format(DATE_RFC2822) . "\nContact: mailto:foo@example.com\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		/** @var SecurityTxtExpiresOldFormat $expiresError */
		$expiresError = $parseResult->getLineErrors()[1][0];
		Assert::type(SecurityTxtExpiresOldFormat::class, $expiresError);
		Assert::same($expires->format(DATE_RFC3339), $expiresError->getCorrectValue());
		Assert::same([], $parseResult->getFileErrors());
		Assert::equal($expires, $parseResult->getSecurityTxt()->getExpires()?->getDateTime());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringMissingExpires(): void
	{
		$contents = "Contact: https://example.com/\nHiring: https://com.example\n#Expires: 2020-10-05T10:20:30+00:00\nExpires\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::equal([4 => [new SecurityTxtLineNeitherFieldNorComment('Expires', SecurityTxtField::Expires)]], $parseResult->getLineErrors());
		Assert::count(1, $parseResult->getFileErrors());
		Assert::type(SecurityTxtNoExpires::class, $parseResult->getFileErrors()[0]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringExpiresNotDate(): void
	{
		$errors = [];
		foreach (['2027-01-01T25:00:00Z', '2027-03-04T05:06:07T08:09:10Z', 'never'] as $value) {
			$parseResult = $this->securityTxtParser->parseString("Expires: {$value}\nContact: https://example.com/\n");
			$errors[$value] = array_map(fn(SecurityTxtSpecViolation $error): string => $error::class, [...$parseResult->getLineErrors()[1] ?? [], ...$parseResult->getFileErrors()]);
		}
		Assert::same([
			'2027-01-01T25:00:00Z' => [SecurityTxtExpiresWrongFormat::class],
			'2027-03-04T05:06:07T08:09:10Z' => [SecurityTxtExpiresWrongFormat::class],
			'never' => [SecurityTxtExpiresWrongFormat::class],
		], $errors);
	}


	public function testParseStringExpiresEmpty(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Expires:\nContact: https://example.com/\n");
		Assert::equal([1 => [new SecurityTxtExpiresWrongFormat(null)]], $parseResult->getLineErrors());
		Assert::same([], $parseResult->getFileErrors());
		Assert::null($parseResult->getSecurityTxt()->getExpires());
	}


	public function testParseStringMultipleExpires(): void
	{
		$contents = "Contact: https://example.com/\nExpires: " . (new DateTime('+2 months'))->format(SecurityTxtExpires::FORMAT) . "\nExpires: " . (new DateTime('+3 months'))->format(SecurityTxtExpires::FORMAT) . "\nHiring: https://com.example/\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		$expiresError = $parseResult->getLineErrors()[3][0];
		Assert::type(SecurityTxtMultipleExpires::class, $expiresError);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringMultipleExpiresAllWrong(): void
	{
		$contents = "Contact: https://example.com/\nExpires: Mon, 15 Aug 2005 15:52:01 +0000\nExpires: Mon, 15 Aug 2015 15:52:01 +0000\nHiring: https://com.example/\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::type(SecurityTxtExpiresOldFormat::class, $parseResult->getLineErrors()[2][0]);
		Assert::type(SecurityTxtMultipleExpires::class, $parseResult->getLineErrors()[3][0]);
		Assert::count(2, $parseResult->getLineErrors());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringMultipleExpiresFirstWrong(): void
	{
		$contents = "Contact: https://example.com/\nExpires: Mon, 15 Aug 2005 15:52:01 +0000\nExpires: " . (new DateTime('+2 months'))->format(SecurityTxtExpires::FORMAT) . "\nHiring: https://com.example/\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::type(SecurityTxtExpiresOldFormat::class, $parseResult->getLineErrors()[2][0]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	/**
	 * A field that may appear only once is counted, whether its value was kept or not
	 */
	public function testParseStringSecondFieldAfterOneNotKept(): void
	{
		$expires = new DateTimeImmutable('+2 months')->format(SecurityTxtExpires::FORMAT);
		$errors = [];
		foreach (["Expires: never\nExpires: {$expires}", "Bug-Bounty: maybe\nBug-Bounty: True", "Preferred-Languages: en; cs\nPreferred-Languages: en"] as $fields) {
			$parseResult = $this->securityTxtParser->parseString("Contact: https://example.com/\n{$fields}\n");
			$errors[$fields] = array_map(fn(array $lineErrors): array => array_map(fn(SecurityTxtSpecViolation $error): string => $error::class, $lineErrors), $parseResult->getLineErrors());
		}
		Assert::same([
			"Expires: never\nExpires: {$expires}" => [2 => [SecurityTxtExpiresWrongFormat::class], 3 => [SecurityTxtMultipleExpires::class]],
			"Bug-Bounty: maybe\nBug-Bounty: True" => [2 => [SecurityTxtBugBountyWrongValue::class], 3 => [SecurityTxtMultipleBugBounty::class]],
			"Preferred-Languages: en; cs\nPreferred-Languages: en" => [2 => [SecurityTxtPreferredLanguagesSeparatorNotComma::class], 3 => [SecurityTxtMultiplePreferredLanguages::class]],
		], $errors);
	}


	public function testParseStringMultipleExpiresFirstCorrect(): void
	{
		$contents = "Contact: https://example.com/\nExpires: " . (new DateTime('+2 months'))->format(SecurityTxtExpires::FORMAT) . "\nExpires: Mon, 15 Aug 2005 15:52:01 +0000\nHiring: https://com.example/\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::count(3, $parseResult->getLineErrors()[3]);
		Assert::type(SecurityTxtMultipleExpires::class, $parseResult->getLineErrors()[3][0]);
		Assert::type(SecurityTxtExpiresOldFormat::class, $parseResult->getLineErrors()[3][1]);
		Assert::type(SecurityTxtExpired::class, $parseResult->getLineErrors()[3][2]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseMultipleFiles(): void
	{
		$assertParsed = function (string $mailto, string $expires): void {
			$contents = "Contact: {$mailto}\nExpires: {$expires}\n";
			$parseResult = $this->securityTxtParser->parseString($contents);
			Assert::same($mailto, $parseResult->getSecurityTxt()->getContact()[0]->getUri());
			Assert::same($expires, $parseResult->getSecurityTxt()->getExpires()?->getDateTime()->format(SecurityTxtExpires::FORMAT));
			Assert::count(0, $parseResult->getLineErrors());
			Assert::count(0, $parseResult->getFileErrors());
			Assert::false($parseResult->hasErrors());
			Assert::false($parseResult->hasWarnings());
		};
		$assertParsed('mailto:foo@bar.example', (new DateTime('+2 months'))->format(SecurityTxtExpires::FORMAT));
		$assertParsed('mailto:bar@foo.example', (new DateTime('+3 months'))->format(SecurityTxtExpires::FORMAT));
	}


	public function testParseMultipleBadFiles(): void
	{
		$contents = "Contact: https://example.com/\nExpires: " . (new DateTime('+2 months'))->format(SecurityTxtExpires::FORMAT) . "\nExpires: " . (new DateTime('+3 months'))->format(SecurityTxtExpires::FORMAT) . "\nHiring: https://com.example/\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::type(SecurityTxtMultipleExpires::class, $parseResult->getLineErrors()[3][0]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());

		$contents = "Expires: Mon, 15 Aug 2005 15:52:01 +0000\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::type(SecurityTxtExpiresOldFormat::class, $parseResult->getLineErrors()[1][0]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringExpiresTooLong(): void
	{
		$contents = "Contact: mailto:bar@foo.example\nExpires: " . (new DateTime('+2 years'))->format(SecurityTxtExpires::FORMAT) . "\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::count(0, $parseResult->getLineErrors());
		Assert::count(1, $parseResult->getLineWarnings());
		Assert::count(1, $parseResult->getLineWarnings()[2]);
		Assert::type(SecurityTxtExpiresTooLong::class, $parseResult->getLineWarnings()[2][0]);
		Assert::false($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
	}


	public function testParseStringMissingContact(): void
	{
		$contents = "Acknowledgments: https://example.com/\nHiring: https://com.example/\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		$contactError = $parseResult->getFileErrors()[0];
		Assert::type(SecurityTxtNoContact::class, $contactError);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringContentNotUtf8(): void
	{
		$parseResult = $this->securityTxtParser->parseString("\xFF\xFE");
		$errors = $parseResult->getFileErrors();
		Assert::count(1, $errors);
		Assert::type(SecurityTxtContentNotUtf8::class, $errors[0]);
		Assert::same([], $parseResult->getFileWarnings());
		Assert::equal([1 => [new SecurityTxtLineNotUtf8("\xFF\xFE", ["\xFF", "\xFE"])]], $parseResult->getLineErrors());
		Assert::same([], $parseResult->getLineWarnings());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		Assert::false($parseResult->isValid());
	}


	public function testParseStringNoEol(): void
	{
		$contents = 'Expires: ' . (new DateTime('+3 months'))->format(SecurityTxtExpires::FORMAT) . "\nContact: https://foo.example/";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::count(1, $parseResult->getLineErrors());
		Assert::count(1, $parseResult->getLineErrors()[2]);
		Assert::type(SecurityTxtLineNoEol::class, $parseResult->getLineErrors()[2][0]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringLineStartingWithWhitespace(): void
	{
		$reported = [];
		foreach ([' Contact: https://example.com/', "\tContact: https://example.com/", "\x0BContact: https://example.com/", '  # A comment: with a colon', ' Not a field', " \t ", 'Contact: https://example.com/ '] as $line) {
			$parseResult = $this->securityTxtParser->parseString("{$line}\n{$this->getValidContents()}");
			$violations = [...$parseResult->getLineErrors()[1] ?? [], ...$parseResult->getLineWarnings()[1] ?? []];
			$reported[$line] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation->getMessage(), $violations);
		}
		Assert::same([
			' Contact: https://example.com/' => ['The line ( Contact: https://example.com/) starts with whitespace'],
			"\tContact: https://example.com/" => ['The line (→Contact: https://example.com/) starts with whitespace'],
			"\x0BContact: https://example.com/" => ['The line (%0BContact: https://example.com/) starts with whitespace'],
			'  # A comment: with a colon' => ['The line (  # A comment: with a colon) starts with whitespace'],
			' Not a field' => ['The line ( Not a field) starts with whitespace', 'The line (Not a field) is neither a field nor a comment'],
			" \t " => [],
			'Contact: https://example.com/ ' => [],
		], $reported);
	}


	public function testParseStringLineStartingWithWhitespaceIsStillParsed(): void
	{
		$parseResult = $this->securityTxtParser->parseString(" Contact: https://example.com/\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n");
		Assert::count(1, $parseResult->getSecurityTxt()->getContact());
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		Assert::type(SecurityTxtLineLeadingWhitespace::class, $parseResult->getLineErrors()[1][0]);
		Assert::same('Contact: https://example.com/', $parseResult->getLineErrors()[1][0]->getCorrectValue());
		Assert::false($parseResult->isValid());
	}


	public function testParseStringWhitespaceOnTheSignatureFramingIsNotReported(): void
	{
		$expires = new DateTimeImmutable('+2 weeks')->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		-----BEGIN PGP SIGNED MESSAGE-----\x0B
		 Hash: SHA512\x0B

		 Contact: https://example.com/
		Expires: {$expires}\x0B
		-----BEGIN PGP SIGNATURE-----\x0B
		 Version: GnuPG v2\x0B

		 fake\x0B
		-----END PGP SIGNATURE-----\x0B
		# After the signature\x0B
		EOT . "\n";
		$signatureProvider = $this->getSignatureProvider(new SecurityTxtWarning(new SecurityTxtSignatureExtensionNotLoaded()));
		$securityTxtSignature = new SecurityTxtSignature($signatureProvider);
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, $securityTxtSignature, $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$reported = [];
		foreach ($securityTxtParser->parseString($contents)->getLineErrors() as $lineNumber => $violations) {
			$reported[$lineNumber] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations);
		}
		Assert::same([1 => [SecurityTxtSignedFileMalformed::class], 4 => [SecurityTxtLineLeadingWhitespace::class], 5 => [SecurityTxtLineWrongEol::class], 11 => [SecurityTxtLineWrongEol::class]], $reported);
	}


	public function testParseStringLineEndingWithWrongWhitespace(): void
	{
		$reported = [];
		$lines = [
			"\x0B",
			" \x0B ",
			" \t",
			"X-Foo: bar\x0B",
			"Contact: https://example.com/\r\r",
			"Contact: https://example.com/\x0B\r",
			"Contact: https://example.com/\r",
			"Contact: https://example.com/ \t",
			" Contact: https://example.com/\x0B",
		];
		foreach ($lines as $line) {
			$parseResult = $this->securityTxtParser->parseString("{$line}\n{$this->getValidContents()}");
			$violations = [...$parseResult->getLineErrors()[1] ?? [], ...$parseResult->getLineWarnings()[1] ?? []];
			$reported[$line] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation->getMessage(), $violations);
		}
		Assert::same([
			"\x0B" => ['The line (%0B) ends with whitespace other than spaces and tabs'],
			" \x0B " => ['The line ( %0B ) ends with whitespace other than spaces and tabs'],
			" \t" => [],
			"X-Foo: bar\x0B" => ['The line (X-Foo: bar%0B) ends with whitespace other than spaces and tabs', 'Field X-Foo is unknown, researchers ignore fields they don\'t support'],
			"Contact: https://example.com/\r\r" => ["The line (Contact: https://example.com/) doesn't end with either <CRLF> or <LF>"],
			"Contact: https://example.com/\x0B\r" => ['The line (Contact: https://example.com/%0B) ends with whitespace other than spaces and tabs'],
			"Contact: https://example.com/\r" => [],
			"Contact: https://example.com/ \t" => [],
			" Contact: https://example.com/\x0B" => [
				'The line ( Contact: https://example.com/) starts with whitespace',
				'The line ( Contact: https://example.com/%0B) ends with whitespace other than spaces and tabs',
			],
		], $reported);
		$lastLine = $this->securityTxtParser->parseString("{$this->getValidContents()}Contact: https://example.com/\x0B")->getLineErrors()[3] ?? [];
		Assert::same([SecurityTxtLineNoEol::class, SecurityTxtLineWrongEol::class], array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $lastLine));
		Assert::null($this->securityTxtParser->parseString("\x0B\n{$this->getValidContents()}")->getLineErrors()[1][0]->getCorrectValue());
	}


	public function testParseStringLineEndingWithWrongWhitespaceIsStillParsed(): void
	{
		$parseResult = $this->securityTxtParser->parseString(" Contact: https://example.com/\x0B\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n");
		Assert::count(1, $parseResult->getSecurityTxt()->getContact());
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		$correctValues = array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation::class, $violation->getCorrectValue()], $parseResult->getLineErrors()[1]);
		Assert::same([
			[SecurityTxtLineLeadingWhitespace::class, 'Contact: https://example.com/'],
			[SecurityTxtLineWrongEol::class, 'Contact: https://example.com/'],
		], $correctValues);
		Assert::false($parseResult->isValid());
	}


	public function testParseStringSpaceAfterColon(): void
	{
		$reported = [];
		$expires = 'Expires:  ' . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT);
		$lines = [
			'Contact:https://example.com/',
			"Contact:\thttps://example.com/",
			'Contact:  https://example.com/',
			'contact:https://example.com/',
			'Contact: https://example.com/',
			'Contact:',
			'Contact: ',
			'Acknowledgments:  https://example.com/thanks',
			'Canonical:  https://example.com/.well-known/security.txt',
			'Encryption:  https://example.com/key.asc',
			$expires,
			'Hiring:  https://example.com/jobs',
			'Policy:  https://example.com/policy',
			'Preferred-Languages:  en',
			'CSAF:https://example.com/provider-metadata.json',
			"CSAF:\thttps://example.com/provider-metadata.json",
			"CSAF: \thttps://example.com/provider-metadata.json",
			"CSAF: \x0Bhttps://example.com/provider-metadata.json",
			'Bug-Bounty:True',
			'Bug-Bounty:  True',
			'X-Foo:bar',
		];
		foreach ($lines as $line) {
			$lineErrors = $this->securityTxtParser->parseString("{$line}\n{$this->getValidContents()}")->getLineErrors();
			$violations = array_filter($lineErrors[1] ?? [], fn(SecurityTxtSpecViolation $violation): bool => $violation instanceof SecurityTxtFieldWrongSpaceAfterColon);
			$reported[$line] = array_values(array_map(fn(SecurityTxtSpecViolation $violation): string => $violation->getMessage(), $violations));
		}
		Assert::same([
			'Contact:https://example.com/' => ['The line (Contact:https://example.com/) should have one space between the colon and the value'],
			"Contact:\thttps://example.com/" => ['The line (Contact:→https://example.com/) should have one space between the colon and the value'],
			'Contact:  https://example.com/' => ['The line (Contact:  https://example.com/) should have one space between the colon and the value'],
			'contact:https://example.com/' => ['The line (contact:https://example.com/) should have one space between the colon and the value'],
			'Contact: https://example.com/' => [],
			'Contact:' => [],
			'Contact: ' => [],
			'Acknowledgments:  https://example.com/thanks' => ['The line (Acknowledgments:  https://example.com/thanks) should have one space between the colon and the value'],
			'Canonical:  https://example.com/.well-known/security.txt' => ['The line (Canonical:  https://example.com/.well-known/security.txt) should have one space between the colon and the value'],
			'Encryption:  https://example.com/key.asc' => ['The line (Encryption:  https://example.com/key.asc) should have one space between the colon and the value'],
			$expires => ["The line ({$expires}) should have one space between the colon and the value"],
			'Hiring:  https://example.com/jobs' => ['The line (Hiring:  https://example.com/jobs) should have one space between the colon and the value'],
			'Policy:  https://example.com/policy' => ['The line (Policy:  https://example.com/policy) should have one space between the colon and the value'],
			'Preferred-Languages:  en' => ['The line (Preferred-Languages:  en) should have one space between the colon and the value'],
			'CSAF:https://example.com/provider-metadata.json' => ['The line (CSAF:https://example.com/provider-metadata.json) should have one space between the colon and the value'],
			"CSAF:\thttps://example.com/provider-metadata.json" => ['The line (CSAF:→https://example.com/provider-metadata.json) should have one space between the colon and the value'],
			"CSAF: \thttps://example.com/provider-metadata.json" => [],
			"CSAF: \x0Bhttps://example.com/provider-metadata.json" => [],
			'Bug-Bounty:True' => ['The line (Bug-Bounty:True) should have one space between the colon and the value'],
			'Bug-Bounty:  True' => [],
			'X-Foo:bar' => [],
		], $reported);
	}


	public function testParseStringSpaceAfterColonIsStillParsed(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Contact:\thttps://example.com/\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n");
		Assert::count(1, $parseResult->getSecurityTxt()->getContact());
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		Assert::type(SecurityTxtFieldWrongSpaceAfterColon::class, $parseResult->getLineErrors()[1][0]);
		Assert::same('Contact: https://example.com/', $parseResult->getLineErrors()[1][0]->getCorrectValue());
		Assert::false($parseResult->isValid());
	}


	public function testParseStringWhitespaceBeforeColon(): void
	{
		$reported = [];
		foreach (['Contact : https://example.com/', "Contact\t: https://example.com/", "Contact\x0B: https://example.com/", 'Contact :https://example.com/', 'X-Foo : bar', 'Contactt : https://example.com/', '# Note : a comment', 'Contact: https://example.com/'] as $line) {
			$parseResult = $this->securityTxtParser->parseString("{$line}\n{$this->getValidContents()}");
			$violations = [...$parseResult->getLineErrors()[1] ?? [], ...$parseResult->getLineWarnings()[1] ?? []];
			$reported[$line] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation->getMessage(), $violations);
		}
		Assert::same([
			'Contact : https://example.com/' => ['The line (Contact : https://example.com/) has whitespace between the field name and the colon'],
			"Contact\t: https://example.com/" => ['The line (Contact→: https://example.com/) has whitespace between the field name and the colon'],
			"Contact\x0B: https://example.com/" => ['The line (Contact%0B: https://example.com/) contains a control character'],
			'Contact :https://example.com/' => [
				'The line (Contact :https://example.com/) has whitespace between the field name and the colon',
				'The line (Contact :https://example.com/) should have one space between the colon and the value',
			],
			'X-Foo : bar' => ['The line (X-Foo : bar) has whitespace between the field name and the colon', 'Field X-Foo is unknown, researchers ignore fields they don\'t support'],
			'Contactt : https://example.com/' => ['The line (Contactt : https://example.com/) has whitespace between the field name and the colon', 'Field Contactt may be a typo, did you mean Contact?'],
			'# Note : a comment' => [],
			'Contact: https://example.com/' => [],
		], $reported);
	}


	public function testParseStringWhitespaceBeforeColonIsStillParsed(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Contact :\thttps://example.com/\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n");
		Assert::count(1, $parseResult->getSecurityTxt()->getContact());
		Assert::same('https://example.com/', $parseResult->getSecurityTxt()->getContact()[0]->getUri());
		$correctValues = array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation::class, $violation->getCorrectValue()], $parseResult->getLineErrors()[1]);
		Assert::same([
			[SecurityTxtFieldWhitespaceBeforeColon::class, 'Contact: https://example.com/'],
			[SecurityTxtFieldWrongSpaceAfterColon::class, 'Contact: https://example.com/'],
		], $correctValues);
		Assert::false($parseResult->isValid());
	}


	public function testParseStringPreferredLanguages(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Contact: mailto:foo@bar.example\nExpires: " . (new DateTime('+3 months'))->format(SecurityTxtExpires::FORMAT) . "\nPreferred-Languages: en,CS\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::same(['en', 'CS'], $parseResult->getSecurityTxt()->getPreferredLanguages()?->getLanguages());
		Assert::false($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringPreferredLanguagesEmpty(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Preferred-Languages:\n");
		Assert::equal([1 => [new SecurityTxtPreferredLanguagesEmpty()]], $parseResult->getLineErrors());
	}


	public function testParseStringMultiplePreferredLanguages(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Preferred-Languages: en\nPreferred-Languages: cs\n");
		Assert::count(1, $parseResult->getLineErrors());
		Assert::type(SecurityTxtMultiplePreferredLanguages::class, $parseResult->getLineErrors()[2][0]);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringPreferredLanguagesBadSeparator(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Preferred-Languages: en, cs;fi. nl\n");
		$error = $parseResult->getLineErrors()[1][0];
		Assert::count(1, $parseResult->getLineErrors());
		Assert::type(SecurityTxtPreferredLanguagesSeparatorNotComma::class, $error);
		Assert::same('The Preferred-Languages field uses wrong separators (#2 ;, #3 .), separate multiple values with a comma (,)', $error->getMessage());
		Assert::same('en, cs, fi, nl', $error->getCorrectValue());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());

		$parseResult = $this->securityTxtParser->parseString("Preferred-Languages: en, cs; fi, nl\n");
		$error = $parseResult->getLineErrors()[1][0];
		Assert::count(1, $parseResult->getLineErrors());
		Assert::type(SecurityTxtPreferredLanguagesSeparatorNotComma::class, $error);
		Assert::same('The Preferred-Languages field uses a wrong separator (#2 ;), separate multiple values with a comma (,)', $error->getMessage());
		Assert::same('en, cs, fi, nl', $error->getCorrectValue());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringPreferredLanguagesCorrectValue(): void
	{
		$values = [
			'English',
			'ENGLISH',
			'english, czech',
			'Slovak, German',
			'English, cz',
			'en_US',
			'cz_CZ',
			'en_US, cs_CZ',
			'zh_Hans_CN',
			'English, Klingon',
			'en, English',
			'EN, English',
			'en_',
			'Deutsch',
			'cz',
			'cze',
			'CZE',
			'cze-CZ',
			'cz-CZ',
			'en, cz, sk',
			'cs, cz',
			'CS, cz',
			'czk',
			'en, czh',
		];
		$reported = [];
		foreach ($values as $value) {
			$reported[$value] = array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation::class, $violation->getCorrectValue()], $this->securityTxtParser->parseString("Preferred-Languages: {$value}\n")->getLineErrors()[1] ?? []);
		}
		$wrong = SecurityTxtPreferredLanguagesWrongLanguageTags::class;
		$czech = SecurityTxtPreferredLanguagesCommonMistake::class;
		Assert::same([
			'English' => [[$wrong, 'en']],
			'ENGLISH' => [[$wrong, 'en']],
			'english, czech' => [[$wrong, 'en, cs']],
			'Slovak, German' => [[$wrong, 'sk, de']],
			'English, cz' => [[$wrong, 'en, cs']],
			'en_US' => [[$wrong, 'en-US']],
			'cz_CZ' => [[$wrong, 'cs-CZ']],
			'en_US, cs_CZ' => [[$wrong, 'en-US, cs-CZ']],
			'zh_Hans_CN' => [[$wrong, 'zh-Hans-CN']],
			'English, Klingon' => [[$wrong, null]],
			'en, English' => [[$wrong, 'en']],
			'EN, English' => [[$wrong, 'EN']],
			'en_' => [[$wrong, null]],
			'Deutsch' => [[$wrong, null]],
			'cz' => [[$czech, 'cs']],
			'cze' => [[$czech, 'cs']],
			'CZE' => [[$czech, 'cs']],
			'cze-CZ' => [[$czech, 'cs-CZ']],
			'cz-CZ' => [[$czech, 'cs-CZ']],
			'en, cz, sk' => [[$czech, 'en, cs, sk']],
			'cs, cz' => [[$czech, 'cs']],
			'CS, cz' => [[$czech, 'CS']],
			'czk' => [],
			'en, czh' => [],
		], $reported);
		Assert::same('Use language tags as defined in RFC 5646, which usually means the shortest ISO 639 code', $this->securityTxtParser->parseString("Preferred-Languages: English\n")->getLineErrors()[1][0]->getHowToFix());
		Assert::same('Use language tags as defined in RFC 5646, which usually means the shortest ISO 639 code, for example en', $this->securityTxtParser->parseString("Preferred-Languages: Deutsch\n")->getLineErrors()[1][0]->getHowToFix());
	}


	public function testParseStringPreferredLanguagesCommonMistake(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Preferred-Languages: CZ,en\n");
		$error = $parseResult->getLineErrors()[1][0];
		Assert::count(1, $parseResult->getLineErrors());
		Assert::type(SecurityTxtPreferredLanguagesCommonMistake::class, $error);
		Assert::same('The language tag #1 CZ in the Preferred-Languages field is not correct, the code for the Czech language is cs', $error->getMessage());
		Assert::same(['CZ', 'en'], $parseResult->getSecurityTxt()->getPreferredLanguages()?->getLanguages());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());

		$parseResult = $this->securityTxtParser->parseString("Preferred-Languages: CZ-Czechia,en\n");
		$error = $parseResult->getLineErrors()[1][0];
		Assert::type(SecurityTxtPreferredLanguagesCommonMistake::class, $error);
		Assert::same('cs-Czechia, en', $error->getCorrectValue());
		Assert::same(['CZ-Czechia', 'en'], $parseResult->getSecurityTxt()->getPreferredLanguages()?->getLanguages());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringAcknowledgments(): void
	{
		$uri = 'https://example.com/ack.gif';
		$parseResult = $this->securityTxtParser->parseString("Acknowledgments: {$uri}\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::same($uri, $parseResult->getSecurityTxt()->getAcknowledgments()[0]->getUri());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringAcknowledgementsTypo(): void
	{
		$uri1 = "https://example.example/whole-of-fame";
		$uri2 = 'https://example.com/ack.gif';
		$parseResult = $this->securityTxtParser->parseString("Acknowledgments: {$uri1}\nAcknowledgements: {$uri2}\n");
		Assert::count(0, $parseResult->getLineErrors());
		$warning = $parseResult->getLineWarnings()[2][0];
		Assert::type(SecurityTxtPossibelFieldTypo::class, $warning);
		Assert::same("Acknowledgments: {$uri2}", $warning->getCorrectValue());
		Assert::count(1, $parseResult->getSecurityTxt()->getAcknowledgments());
		Assert::same($uri1, $parseResult->getSecurityTxt()->getAcknowledgments()[0]->getUri());
		Assert::true($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
	}


	public function testParseStringHiring(): void
	{
		$uri = 'https://example.com/cv.psd';
		$parseResult = $this->securityTxtParser->parseString("Hiring: {$uri}\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::same($uri, $parseResult->getSecurityTxt()->getHiring()[0]->getUri());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringPolicy(): void
	{
		$uri = 'https://example.com/policy.pcx';
		$parseResult = $this->securityTxtParser->parseString("Policy: {$uri}\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::same($uri, $parseResult->getSecurityTxt()->getPolicy()[0]->getUri());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringEncryption(): void
	{
		$uri = 'https://example.com/keys.ico';
		$parseResult = $this->securityTxtParser->parseString("Encryption: {$uri}\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::same($uri, $parseResult->getSecurityTxt()->getEncryption()[0]->getUri());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	/**
	 * @param class-string<SecurityTxtSpecViolation> $violationClass
	 * @dataProvider getInvalidFileLocations
	 */
	public function testParseStringInvalidFileLocationIsReportedNotThrown(string $fileLocation, string $violationClass, ?string $correctValue): void
	{
		$parseResult = $this->securityTxtParser->parseString($this->getValidContents(), $fileLocation);
		Assert::count(1, $parseResult->getFileErrors());
		Assert::type($violationClass, $parseResult->getFileErrors()[0]);
		// The value offered as the fix has to differ from the one just rejected, whatever case the scheme was written in
		$actualCorrectValue = $parseResult->getFileErrors()[0]->getCorrectValue();
		Assert::same($correctValue, $actualCorrectValue !== null ? new SecurityTxtPrintableValue($actualCorrectValue)->render() : null);
		Assert::same([], $parseResult->getLineErrors());
		Assert::same([], $parseResult->getLineWarnings());
		Assert::false($parseResult->isValid());
	}


	/**
	 * @return array<string, array{0:string, 1:class-string<SecurityTxtSpecViolation>, 2:?string}>
	 */
	public function getInvalidFileLocations(): array
	{
		return [
			'http' => ['http://example.com/.well-known/security.txt', SecurityTxtFileLocationNotHttps::class, 'https://example.com/.well-known/security.txt'],
			'HTTP uppercase' => ['HTTP://example.com/.well-known/security.txt', SecurityTxtFileLocationNotHttps::class, 'https://example.com/.well-known/security.txt'],
			'not a URI' => ['example.com/.well-known/security.txt', SecurityTxtFileLocationNotUri::class, null],
		];
	}


	public function testParseStringLineNotUtf8(): void
	{
		$files = [
			"Contact:\xA0mailto:security@example.com\n",
			"# caf\u{E9}, caf\xE9\n",
			"# caf\u{E9}\n# caf\xE9\n",
			"# caf\xE9\nContact: mailto:security@example.com\n# na\xEFve\n",
			"# Bezpe\xE8nost \xE8\xE1\n",
			"Contact: mailto:security@example.com\r# caf\xE9\r",
			"# \xC5",
			"Contact: https://example.com\xC0\xAFsecurity\n",
			"# caf\u{E9}\xA0\n",
			"# \u{20AC}\xAC\n",
			"# \u{1F600}\x80\n",
			"# \xA9\xAE\n",
			"# caf\xE9 \n",
		];
		$reported = [];
		foreach ($files as $contents) {
			$parseResult = $this->securityTxtParser->parseString($contents);
			$reported[$contents] = array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation->getMessage(), $violation->getHowToFix()], $violations), $parseResult->getLineErrors());
		}
		Assert::same([
			"Contact:\xA0mailto:security@example.com\n" => [1 => [["The line (Contact:%A0mailto:security@example.com) contains %A0, which isn't valid UTF-8", 'Replace %A0 with the character it was meant to be, encoded in UTF-8']]],
			"# caf\u{E9}, caf\xE9\n" => [1 => [["The line (# caf%C3%A9, caf%E9) contains %E9, which isn't valid UTF-8", 'Replace %E9 with the character it was meant to be, encoded in UTF-8']]],
			"# caf\u{E9}\n# caf\xE9\n" => [2 => [["The line (# caf%E9) contains %E9, which isn't valid UTF-8", 'Replace %E9 with the character it was meant to be, encoded in UTF-8']]],
			"# caf\xE9\nContact: mailto:security@example.com\n# na\xEFve\n" => [
				1 => [["The line (# caf%E9) contains %E9, which isn't valid UTF-8", 'Replace %E9 with the character it was meant to be, encoded in UTF-8']],
				3 => [["The line (# na%EFve) contains %EF, which isn't valid UTF-8", 'Replace %EF with the character it was meant to be, encoded in UTF-8']],
			],
			"# Bezpe\xE8nost \xE8\xE1\n" => [1 => [["The line (# Bezpe%E8nost %E8%E1) contains %E8, %E1, which aren't valid UTF-8", 'Replace %E8, %E1 with the characters they were meant to be, encoded in UTF-8']]],
			"Contact: mailto:security@example.com\r# caf\xE9\r" => [2 => [["The line (# caf%E9) contains %E9, which isn't valid UTF-8", 'Replace %E9 with the character it was meant to be, encoded in UTF-8']]],
			"# \xC5" => [1 => [["The line (# %C5) contains %C5, which isn't valid UTF-8", 'Replace %C5 with the character it was meant to be, encoded in UTF-8']]],
			"Contact: https://example.com\xC0\xAFsecurity\n" => [1 => [["The line (Contact: https://example.com%C0%AFsecurity) contains %C0%AF, which isn't valid UTF-8", 'Replace %C0%AF with the character it was meant to be, encoded in UTF-8']]],
			"# caf\u{E9}\xA0\n" => [1 => [["The line (# caf%C3%A9%A0) contains %A0, which isn't valid UTF-8", 'Replace %A0 with the character it was meant to be, encoded in UTF-8']]],
			"# \u{20AC}\xAC\n" => [1 => [["The line (# %E2%82%AC%AC) contains %AC, which isn't valid UTF-8", 'Replace %AC with the character it was meant to be, encoded in UTF-8']]],
			"# \u{1F600}\x80\n" => [1 => [["The line (# %F0%9F%98%80%80) contains %80, which isn't valid UTF-8", 'Replace %80 with the character it was meant to be, encoded in UTF-8']]],
			"# \xA9\xAE\n" => [1 => [["The line (# %A9%AE) contains %A9, %AE, which aren't valid UTF-8", 'Replace %A9, %AE with the characters they were meant to be, encoded in UTF-8']]],
			"# caf\xE9 \n" => [1 => [["The line (# caf%E9 ) contains %E9, which isn't valid UTF-8", 'Replace %E9 with the character it was meant to be, encoded in UTF-8']]],
		], $reported);
	}


	/**
	 * Said once for the file, because there's nothing to fix on any single line
	 */
	public function testParseStringContentUtf16(): void
	{
		$expires = new DateTimeImmutable('+2 months')->format(SecurityTxtExpires::FORMAT);
		$text = "Contact: mailto:security@example.com\r\nExpires: {$expires}\r\n";
		$littleEndian = chunk_split($text, 1, "\0");
		$bigEndian = "\0" . substr($littleEndian, 0, -1);
		$utf16 = [['The file content is encoded in UTF-16, not in UTF-8', 'Save the file as UTF-8 without a byte order mark (BOM)']];
		$notUtf8 = [['The file content is not encoded in UTF-8', "Replace each byte the lines say isn't UTF-8 with the character it was meant to be, encoded in UTF-8"]];
		$files = [
			'little endian with a byte order mark' => ["\xFF\xFE{$littleEndian}", $utf16, []],
			'big endian with a byte order mark' => ["\xFE\xFF{$bigEndian}", $utf16, []],
			'little endian' => [$littleEndian, $utf16, []],
			'big endian' => [$bigEndian, $utf16, []],
			'little endian with a byte order mark, the second character is not ASCII' => ["\xFF\xFE#\0\x0C\x01", $utf16, []],
			'big endian with a byte order mark, the second character is not ASCII' => ["\xFE\xFF\0#\x01\x0C", $utf16, []],
			'little endian byte order mark in a file in another encoding' => ["\xFF\xFE{$text}", $notUtf8, [1]],
			'big endian byte order mark in a file in another encoding' => ["\xFE\xFF{$text}", $notUtf8, [1]],
			'the second byte is a NUL' => ["C\0" . substr($text, 1), [], [1]],
			'the first byte is a NUL' => ["\0{$text}", [], [1]],
		];
		$expected = $reported = [];
		foreach ($files as $name => [$contents, $fileErrors, $lines]) {
			$expected[$name] = [$fileErrors, $lines];
			$parseResult = $this->securityTxtParser->parseString($contents);
			$reported[$name] = [
				array_map(fn(SecurityTxtSpecViolation $violation): array => [$violation->getMessage(), $violation->getHowToFix()], $parseResult->getFileErrors()),
				array_keys($parseResult->getLineErrors()),
			];
		}
		Assert::same($expected, $reported);
	}


	public function testParseStringInvalidFileLocationIsReportedWithContentThatIsNotUtf8(): void
	{
		// Both are wrong at once and the early return for the contents must still carry the location, which is the other line this reaches
		$parseResult = $this->securityTxtParser->parseString("\xFF\xFE", 'http://example.com/.well-known/security.txt');
		Assert::count(2, $parseResult->getFileErrors());
		Assert::type(SecurityTxtFileLocationNotHttps::class, $parseResult->getFileErrors()[0]);
		Assert::type(SecurityTxtContentNotUtf8::class, $parseResult->getFileErrors()[1]);
		Assert::false($parseResult->isValid());
	}


	public function testParseFetchResultHttpFinalUrlIsReportedNotThrown(): void
	{
		// The way the bug was actually reached: the fetcher allows http, so a host redirecting its security.txt to one leaves an http final URL for the parser
		$contents = $this->getValidContents();
		$fetchResult = new SecurityTxtFetchResult(
			new Url('https://example.com/.well-known/security.txt'),
			new Url('http://example.com/security.txt'),
			[],
			$contents,
			false,
			$this->securityTxtSplitLines->splitLines($contents),
			[],
			[],
		);
		$parseResult = $this->securityTxtParser->parseFetchResult($fetchResult);
		Assert::count(1, $parseResult->getFileErrors());
		Assert::type(SecurityTxtFileLocationNotHttps::class, $parseResult->getFileErrors()[0]);
		Assert::same('http://example.com/security.txt', $parseResult->getSecurityTxt()->getFileLocation());
		Assert::false($parseResult->isValid());
	}


	private function getValidContents(): string
	{
		return "Contact: mailto:foo@example.com\nExpires: " . new DateTimeImmutable('+42 days')->format(SecurityTxtExpires::FORMAT) . "\n";
	}


	public function testParseStringCsaf(): void
	{
		$uri = 'HTTP://example.net/';
		$parseResult = $this->securityTxtParser->parseString("CSAF: {$uri}\n");
		Assert::count(1, $parseResult->getLineErrors());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		Assert::same(SecurityTxtCsafNotHttps::class, $parseResult->getLineErrors()[1][0]::class);
		Assert::same('If the CSAF field indicates a web URI, then it must begin with "https://"', $parseResult->getLineErrors()[1][0]->getMessage());
		// A correct value the violation knows to be a URL is handed over as one, so it reads as itself wherever it is printed
		$correctValue = $parseResult->getLineErrors()[1][0]->getCorrectValue();
		Assert::equal(new Url('https://example.net/'), $correctValue);
		Assert::same('https://example.net/', new SecurityTxtPrintableValue($correctValue ?? '')->render());

		$uri = 'https://example.net/data/provider-metadata.json';
		$parseResult = $this->securityTxtParser->parseString("CSAF: {$uri}\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::same($uri, $parseResult->getSecurityTxt()->getCsaf()[0]->getUri());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringBugBounty(): void
	{
		$parseResult = $this->securityTxtParser->parseString("Bug-Bounty: true\n");
		Assert::count(1, $parseResult->getLineErrors());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		Assert::same(SecurityTxtBugBountyWrongCase::class, $parseResult->getLineErrors()[1][0]::class);
		Assert::same('The first letter of the Bug-Bounty field value true should be uppercase', $parseResult->getLineErrors()[1][0]->getMessage());
		Assert::same('True', $parseResult->getLineErrors()[1][0]->getCorrectValue());

		$parseResult = $this->securityTxtParser->parseString("Bug-Bounty: pizza\n");
		Assert::count(1, $parseResult->getLineErrors());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		Assert::same(SecurityTxtBugBountyWrongValue::class, $parseResult->getLineErrors()[1][0]::class);
		Assert::same('The value of the Bug-Bounty field (pizza) should be either True or False', $parseResult->getLineErrors()[1][0]->getMessage());
		Assert::same('Change the value of the Bug-Bounty field to True or False', $parseResult->getLineErrors()[1][0]->getHowToFix());

		$parseResult = $this->securityTxtParser->parseString("Bug-Bounty: True\n");
		Assert::count(0, $parseResult->getLineErrors());
		Assert::true($parseResult->getSecurityTxt()->getBugBounty()?->rewards());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
	}


	public function testParseStringUnknownField(): void
	{
		$contents = "Foo: bar\nHash: file-not-signed-0123\nContact: https://example.com/\nExpires: " . (new DateTime('+3 weeks'))->format(SecurityTxtExpires::FORMAT) . "\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::count(0, $parseResult->getLineErrors());
		Assert::false($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
		Assert::count(2, $parseResult->getLineWarnings());
		Assert::count(0, $parseResult->getFileWarnings());
		Assert::type(SecurityTxtUnknownField::class, $parseResult->getLineWarnings()[1][0]);
		Assert::type(SecurityTxtUnknownField::class, $parseResult->getLineWarnings()[2][0]);
	}


	public function testParseStringSignedFile(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		Canonical: https://foo.bar.example/
		-----BEGIN PGP SIGNATURE-----

		iJIEARYKADoWIQSvbhd14xH/eOkR59x/h5ABqcj1CgUCaH7y/xwcc3RpbGwudGVz
		dHNAbGlicmFyeS5leGFtcGxlAAoJEH+HkAGpyPUKRvEA/2cVGZs54ieQ7s1nSTla
		6O+JHJNaLOf3llvGRi55gW+BAQCDVLTj2q7cbHPS78lD/uvsgFI3NVWwZx8m72sx
		SmjCCQ==
		=bZYA
		-----END PGP SIGNATURE-----
		EOT . "\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::false($parseResult->hasErrors());
		// Not hasWarnings() so that a failure says what the warning was, verifying a signature can fail for environmental reasons
		Assert::same([], $parseResult->getLineWarnings());
		Assert::same([], $parseResult->getFileWarnings());
		Assert::same('AF6E1775E311FF78E911E7DC7F879001A9C8F50A', $parseResult->getSecurityTxt()->getSignatureVerifyResult()?->getKeyFingerprint());
	}


	public function testParseStringLoneCarriageReturn(): void
	{
		$expires = new DateTimeImmutable('+2 months')->format(SecurityTxtExpires::FORMAT);
		$parseResult = $this->securityTxtParser->parseString("Contact: https://example.com/\rExpires: {$expires}\n");
		Assert::equal([1 => [new SecurityTxtLineNoEol('Contact: https://example.com/')]], $parseResult->getLineErrors());
		Assert::same([], $parseResult->getFileErrors());
		Assert::same($expires, $parseResult->getSecurityTxt()->getExpires()?->getValue());
	}


	public function testParseStringSignedFileWithByteOrderMark(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		\u{FEFF}-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		Canonical: https://foo.bar.example/
		-----BEGIN PGP SIGNATURE-----

		iJIEARYKADoWIQSvbhd14xH/eOkR59x/h5ABqcj1CgUCaH7y/xwcc3RpbGwudGVz
		dHNAbGlicmFyeS5leGFtcGxlAAoJEH+HkAGpyPUKRvEA/2cVGZs54ieQ7s1nSTla
		6O+JHJNaLOf3llvGRi55gW+BAQCDVLTj2q7cbHPS78lD/uvsgFI3NVWwZx8m72sx
		SmjCCQ==
		=bZYA
		-----END PGP SIGNATURE-----
		EOT . "\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::equal([1 => [new SecurityTxtByteOrderMark()]], $parseResult->getLineErrors());
		Assert::same([], $parseResult->getLineWarnings());
		Assert::same('AF6E1775E311FF78E911E7DC7F879001A9C8F50A', $parseResult->getSecurityTxt()->getSignatureVerifyResult()?->getKeyFingerprint());
	}


	public function testParseStringSignedFileDamaged(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		Canonical: https://foo.bar.example/
		-----BEGIN PGP SIGNATURE-----
		yes, but
		-----END PGP SIGNATURE-----
		EOT . "\n";
		$parseResult = $this->securityTxtParser->parseString($contents);
		Assert::same([], $parseResult->getLineWarnings());
		Assert::count(1, $parseResult->getLineErrors());
		Assert::same('The file is not signed as one whole message, the signed file breaks at the line (yes, but), so the signature is not verified', $parseResult->getLineErrors()[8][0]->getMessage());
		Assert::null($parseResult->getSecurityTxt()->getSignatureVerifyResult());
	}


	public function testParseStringSignatureFailures(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		Canonical: https://foo.bar.example/
		-----BEGIN PGP SIGNATURE-----

		iAEE
		-----END PGP SIGNATURE-----
		EOT . "\n";

		$signatureProvider = $this->getSignatureProvider(new SecurityTxtError(new SecurityTxtSignatureInvalid()));
		$securityTxtSignature = new SecurityTxtSignature($signatureProvider);
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, $securityTxtSignature, $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		Assert::count(1, $parseResult->getLineErrors());
		Assert::count(0, $parseResult->getLineWarnings());
		Assert::type(SecurityTxtSignatureInvalid::class, $parseResult->getLineErrors()[1][0]);

		$signatureProvider = $this->getSignatureProvider(new SecurityTxtWarning(new SecurityTxtSignatureExtensionNotLoaded()));
		$securityTxtSignature = new SecurityTxtSignature($signatureProvider);
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, $securityTxtSignature, $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::false($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
		Assert::count(0, $parseResult->getLineErrors());
		Assert::count(1, $parseResult->getLineWarnings());
		Assert::type(SecurityTxtSignatureExtensionNotLoaded::class, $parseResult->getLineWarnings()[1][0]);
	}


	public function testParseStringDoesNotVerifyMoreThanOneSignedMessage(): void
	{
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString(str_repeat("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: https://example.com/\n-----BEGIN PGP SIGNATURE-----\n\niAEE\n-----END PGP SIGNATURE-----\n", 50));
		Assert::same([], $verified);
		Assert::same([9], array_keys(array_filter($parseResult->getLineErrors(), fn(array $violations): bool => !$violations[0] instanceof SecurityTxtLineNeitherFieldNorComment)));
	}


	public function testParseStringFieldsOutsideSignedPartOfFile(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		Contact: https://before.example/
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		Canonical: https://foo.bar.example/
		-----BEGIN PGP SIGNATURE-----

		fake
		-----END PGP SIGNATURE-----
		Contact: https://after.example/
		EOT . "\n";
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::false($parseResult->isValid());
		Assert::same([1], array_keys($parseResult->getLineErrors()));
		Assert::type(SecurityTxtSignedFileMalformed::class, $parseResult->getLineErrors()[1][0]);
		Assert::same([], $verified);
		Assert::null($parseResult->getSecurityTxt()->getSignatureVerifyResult());
		$contacts = $parseResult->getSecurityTxt()->getContact();
		Assert::count(3, $contacts);
		Assert::same('https://before.example/', $contacts[0]->getUri());
		Assert::same('https://example.com/', $contacts[1]->getUri());
		Assert::same('https://after.example/', $contacts[2]->getUri());
	}


	public function testParseStringMultipleCleartextHeaders(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		-----BEGIN PGP SIGNATURE-----

		fake
		-----END PGP SIGNATURE-----
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://attacker.example/
		EOT . "\n";
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::false($parseResult->isValid());
		Assert::same([10], array_keys($parseResult->getLineErrors()));
		Assert::type(SecurityTxtSignedFileMalformed::class, $parseResult->getLineErrors()[10][0]);
		Assert::same([], $verified);
		Assert::null($parseResult->getSecurityTxt()->getSignatureVerifyResult());
	}


	public function testParseStringSignatureArmorContentsNotParsed(): void
	{
		$expires = (new DateTime('+2 weeks'))->format(SecurityTxtExpires::FORMAT);
		$contents = <<< EOT
		-----BEGIN PGP SIGNED MESSAGE-----
		Hash: SHA512

		Contact: https://example.com/
		Expires: {$expires}
		Canonical: https://foo.bar.example/
		-----BEGIN PGP SIGNATURE-----
		Version: GnuPG v2

		Contact: https://attacker.example/
		-----END PGP SIGNATURE-----
		EOT . "\n";
		$signatureProvider = $this->getSignatureProvider(new SecurityTxtWarning(new SecurityTxtSignatureExtensionNotLoaded()));
		$securityTxtSignature = new SecurityTxtSignature($signatureProvider);
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, $securityTxtSignature, $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::same([], $parseResult->getLineWarnings());
		Assert::same([10], array_keys($parseResult->getLineErrors()));
		Assert::type(SecurityTxtSignedFileMalformed::class, $parseResult->getLineErrors()[10][0]);
		$contacts = $parseResult->getSecurityTxt()->getContact();
		Assert::count(1, $contacts);
		Assert::same('https://example.com/', $contacts[0]->getUri());
	}


	/**
	 * Each file is one of the variants of a signed file, keyed by what it is, and only one that is a whole signed message reaches the verifier
	 */
	public function testParseStringSignedFileFormat(): void
	{
		$expires = new DateTimeImmutable('+2 weeks')->format(SecurityTxtExpires::FORMAT);
		$header = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n";
		$text = "Contact: https://example.com/\nExpires: {$expires}\n";
		$signature = "-----BEGIN PGP SIGNATURE-----\n\niAEE\n=AAAA\n-----END PGP SIGNATURE-----\n";
		$packets = fn(string $packets): string => str_replace("iAEE\n", chunk_split(base64_encode($packets), 64, "\n"), $signature);
		$long = base64_encode("\x88\x3A" . str_repeat("\x00", 58));
		$files = [
			'signed' => $header . $text . $signature,
			'signed with CRLF' => str_replace("\n", "\r\n", $header . $text . $signature),
			'signed with an armor header' => $header . $text . str_replace("-----\n\n", "-----\nVersion: GnuPG v2\n\n", $signature),
			'signed with two hash algorithms' => str_replace('SHA512', 'SHA256,SHA512', $header) . $text . $signature,
			'signed with dash escaped lines' => $header . $text . "- -- dashes\n- Hiring: https://example.com/jobs\n" . $signature,
			'a comment before the header' => "# Hi\n" . $header . $text . $signature,
			'a field before the header' => "Contact: https://before.example/\n" . $header . $text . $signature,
			'an empty line after the signature' => $header . $text . $signature . "\n",
			'a field after the signature' => $header . $text . $signature . "Contact: https://after.example/\n",
			'a second signed message' => $header . $text . $signature . $header . $text . $signature,
			'other OpenPGP data before the header' => "-----BEGIN PGP MESSAGE-----\n\nowE=\n-----END PGP MESSAGE-----\n" . $header . $text . $signature,
			'the header with a space after it' => str_replace("MESSAGE-----\n", "MESSAGE----- \n", $header) . $text . $signature,
			'the header with a space before it' => ' ' . $header . $text . $signature,
			'no hash header' => "-----BEGIN PGP SIGNED MESSAGE-----\n\n" . $text . $signature,
			'a comment header' => "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\nComment: x\n\n" . $text . $signature,
			'a dash line not escaped' => $header . $text . "-----END PGP SIGNATURE-----\nContact: https://injected.example/\n" . $signature,
			'not Base64 in the signature' => $header . $text . str_replace('iAEE', 'yes, but', $signature),
			'no signature data' => $header . $text . str_replace("iAEE\n=AAAA\n", '', $signature),
			'a compressed packet in the signature' => $header . $text . str_replace('iAEE', 'oAEB', $signature),
			'a signature packet of indeterminate length' => $header . $text . $packets("\x8B" . str_repeat("\x00", 8)),
			'a signature packet then a compressed one' => $header . $text . $packets("\x88\x01\x04\xA0\x01\x01"),
			'a partial body length' => $header . $text . $packets("\xC2\xE1\x88\x00"),
			'the shortest partial body length' => $header . $text . $packets("\xC2\xE0\x00" . str_repeat("\x00", 8384)),
			'the longest partial body length' => $header . $text . $packets("\xC2\xFE\x00\x00\x00\x00"),
			'a packet one byte short' => $header . $text . $packets("\x88\x02\x04"),
			'a packet header cut short' => $header . $text . $packets("\x88\x00\xC2"),
			'not a packet header' => $header . $text . $packets("\x08\x00"),
			'old format two octet length' => $header . $text . $packets("\x89\x01\x00" . str_repeat("\x00", 256)),
			'old format four octet length' => $header . $text . $packets("\x8A\x00\x00\x00\x01\x04"),
			'new format one octet length' => $header . $text . $packets("\xC2\xBF" . str_repeat("\x00", 191)),
			'new format two octet length' => $header . $text . $packets("\xC2\xC0\x00" . str_repeat("\x00", 192)),
			'new format longest two octet length' => $header . $text . $packets("\xC2\xDF\xFF" . str_repeat("\x00", 8383)),
			'new format five octet length' => $header . $text . $packets("\xC2\xFF\x00\x00\x00\x01\x04"),
			'two signature packets' => $header . $text . $packets("\x88\x01\x04\x88\x01\x04"),
			'a 76 character Base64 line' => $header . $text . str_replace('iAEE', base64_encode("\x88\x37" . str_repeat("\x00", 55)), $signature),
			'a 77 character Base64 line' => $header . $text . str_replace('iAEE', substr($long, 0, 77) . "\n" . substr($long, 77), $signature),
			'Base64 after the padding' => $header . $text . str_replace("iAEE\n", "iAE=\nAAAA\n", $signature),
			'a stray Base64 character' => $header . $text . str_replace('iAEE', 'iAEEi', $signature),
			'whitespace on the line after the hash header' => str_replace("SHA512\n\n", "SHA512\n \n", $header) . $text . $signature,
			'whitespace on the line after the armor header' => $header . $text . str_replace("SIGNATURE-----\n\n", "SIGNATURE-----\n \n", $signature),
			'more after the hash algorithm' => str_replace('SHA512', 'SHA512 x', $header) . $text . $signature,
			'a line starting with one dash' => $header . $text . "-x\n" . $signature,
			'an armor header without a space' => $header . $text . str_replace("-----\n\n", "-----\nVersion:x\n\n", $signature),
			'Base64 after the checksum' => $header . $text . str_replace("=AAAA\n", "=AAAA\niAEE\n", $signature),
			'two checksums' => $header . $text . str_replace("=AAAA\n", "=AAAA\n=AAAA\n", $signature),
			'a checksum alone' => $header . $text . str_replace("iAEE\n", '', $signature),
			'the file ends after the hash header' => "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n",
			'a literal packet in the signature' => $header . $text . str_replace('iAEE', 'ywFi', $signature),
			'no signature tail' => $header . $text . str_replace("-----END PGP SIGNATURE-----\n", '', $signature),
			'a lone CR in the signed text' => $header . "# note\r- Contact: https://other.example/\n" . $text . $signature,
		];
		$reported = [];
		foreach ($files as $name => $contents) {
			$verified = [];
			$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
				$verified[] = $text;
			});
			$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
			$parseResult = $securityTxtParser->parseString($contents);
			$errors = [];
			foreach ($parseResult->getLineErrors() as $lineNumber => $violations) {
				$errors[$lineNumber] = array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations);
			}
			$reported[$name] = [$errors, $verified !== [], $parseResult->getSecurityTxt()->getSignatureVerifyResult() !== null];
		}
		$malformed = SecurityTxtSignedFileMalformed::class;
		$neither = SecurityTxtLineNeitherFieldNorComment::class;
		$invalid = SecurityTxtSignatureInvalid::class;
		Assert::same([
			'signed' => [[], true, true],
			'signed with CRLF' => [[], true, true],
			'signed with an armor header' => [[], true, true],
			'signed with two hash algorithms' => [[], true, true],
			'signed with dash escaped lines' => [[6 => [$neither]], true, true],
			'a comment before the header' => [[1 => [$malformed]], false, false],
			'a field before the header' => [[1 => [$malformed]], false, false],
			'an empty line after the signature' => [[11 => [$malformed]], false, false],
			'a field after the signature' => [[11 => [$malformed]], false, false],
			'a second signed message' => [[11 => [$malformed], 15 => [SecurityTxtMultipleExpires::class], 16 => [$neither], 18 => [$neither], 19 => [$neither], 20 => [$neither]], false, false],
			'other OpenPGP data before the header' => [[1 => [$neither, $malformed], 3 => [$neither], 4 => [$neither]], false, false],
			'the header with a space after it' => [[1 => [$malformed]], false, false],
			'the header with a space before it' => [[1 => [$malformed]], false, false],
			'no hash header' => [[2 => [$malformed]], false, false],
			'a comment header' => [[3 => [$malformed]], false, false],
			'a dash line not escaped' => [[6 => [$neither, $malformed]], false, false],
			'not Base64 in the signature' => [[8 => [$malformed]], false, false],
			'no signature data' => [[6 => [$invalid]], false, false],
			'a compressed packet in the signature' => [[6 => [$invalid]], false, false],
			'a signature packet of indeterminate length' => [[6 => [$invalid]], false, false],
			'a signature packet then a compressed one' => [[6 => [$invalid]], false, false],
			'a partial body length' => [[6 => [$invalid]], false, false],
			'the shortest partial body length' => [[6 => [$invalid]], false, false],
			'the longest partial body length' => [[6 => [$invalid]], false, false],
			'a packet one byte short' => [[6 => [$invalid]], false, false],
			'a packet header cut short' => [[6 => [$invalid]], false, false],
			'not a packet header' => [[6 => [$invalid]], false, false],
			'old format two octet length' => [[], true, true],
			'old format four octet length' => [[], true, true],
			'new format one octet length' => [[], true, true],
			'new format two octet length' => [[], true, true],
			'new format longest two octet length' => [[], true, true],
			'new format five octet length' => [[], true, true],
			'two signature packets' => [[], true, true],
			'a 76 character Base64 line' => [[], true, true],
			'a 77 character Base64 line' => [[8 => [$malformed]], false, false],
			'Base64 after the padding' => [[9 => [$malformed]], false, false],
			'a stray Base64 character' => [[6 => [$invalid]], false, false],
			'whitespace on the line after the hash header' => [[3 => [$malformed]], false, false],
			'whitespace on the line after the armor header' => [[7 => [$malformed]], false, false],
			'more after the hash algorithm' => [[2 => [$malformed]], false, false],
			'a line starting with one dash' => [[6 => [$neither, $malformed]], false, false],
			'an armor header without a space' => [[7 => [$malformed]], false, false],
			'Base64 after the checksum' => [[10 => [$malformed]], false, false],
			'two checksums' => [[10 => [$malformed]], false, false],
			'a checksum alone' => [[8 => [$malformed]], false, false],
			'the file ends after the hash header' => [[2 => [$malformed]], false, false],
			'a literal packet in the signature' => [[6 => [$invalid]], false, false],
			'no signature tail' => [[9 => [$malformed]], false, false],
			'a lone CR in the signed text' => [[4 => [SecurityTxtLineNoEol::class, $malformed]], false, false],
		], $reported);
	}


	public function testParseStringSignedFileDashEscapedLineIsRead(): void
	{
		$contents = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n- Contact: https://example.com/\n- -----BEGIN PGP SIGNATURE-----\nHiring: https://example.com/jobs\n- -----BEGIN PGP SIGNED MESSAGE-----\nPolicy: https://example.com/policy\n-----BEGIN PGP SIGNATURE-----\n\niAEE\n-----END PGP SIGNATURE-----\n";
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::same([$contents], $verified);
		Assert::same(['https://example.com/'], array_map(fn(SecurityTxtContact $contact): string => $contact->getUri(), $parseResult->getSecurityTxt()->getContact()));
		Assert::same(['https://example.com/jobs'], array_map(fn(SecurityTxtHiring $hiring): string => $hiring->getUri(), $parseResult->getSecurityTxt()->getHiring()));
		Assert::same(['https://example.com/policy'], array_map(fn(SecurityTxtPolicy $policy): string => $policy->getUri(), $parseResult->getSecurityTxt()->getPolicy()));
		Assert::equal([5 => [new SecurityTxtLineNeitherFieldNorComment('-----BEGIN PGP SIGNATURE-----')], 7 => [new SecurityTxtLineNeitherFieldNorComment('-----BEGIN PGP SIGNED MESSAGE-----')]], $parseResult->getLineErrors());
		Assert::notNull($parseResult->getSecurityTxt()->getSignatureVerifyResult());
	}


	public function testParseStringFramingLookalikeInSignedTextIsText(): void
	{
		$expires = new DateTimeImmutable('+2 weeks')->format(SecurityTxtExpires::FORMAT);
		$contents = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: https://example.com/\nExpires: {$expires}\n -----BEGIN PGP SIGNATURE-----\n -----END PGP SIGNATURE-----\nHiring: https://example.com/jobs\n -----BEGIN PGP SIGNED MESSAGE-----\nPolicy: https://example.com/policy\n-----BEGIN PGP SIGNATURE-----\n\niAEE\n-----END PGP SIGNATURE-----\n";
		$verified = [];
		$signatureProvider = $this->getGoodSignatureProvider(function (string $text) use (&$verified): void {
			$verified[] = $text;
		});
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($signatureProvider), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::same([$contents], $verified);
		Assert::same([6 => [SecurityTxtLineLeadingWhitespace::class, SecurityTxtLineNeitherFieldNorComment::class], 7 => [SecurityTxtLineLeadingWhitespace::class, SecurityTxtLineNeitherFieldNorComment::class], 9 => [SecurityTxtLineLeadingWhitespace::class, SecurityTxtLineNeitherFieldNorComment::class]], array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations), $parseResult->getLineErrors()));
		Assert::same(['https://example.com/jobs'], array_map(fn(SecurityTxtHiring $hiring): string => $hiring->getUri(), $parseResult->getSecurityTxt()->getHiring()));
		Assert::same(['https://example.com/policy'], array_map(fn(SecurityTxtPolicy $policy): string => $policy->getUri(), $parseResult->getSecurityTxt()->getPolicy()));
	}


	public function testParseStringFramingLookalikeInTheSignatureIsSignature(): void
	{
		$expires = new DateTimeImmutable('+2 weeks')->format(SecurityTxtExpires::FORMAT);
		$contents = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: https://example.com/\nExpires: {$expires}\n-----BEGIN PGP SIGNATURE-----\n\n -----END PGP SIGNATURE-----\nHiring: https://example.com/jobs\niAEE\n-----END PGP SIGNATURE-----\n";
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($this->getSignatureProvider(new SecurityTxtWarning(new SecurityTxtSignatureExtensionNotLoaded()))), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		$parseResult = $securityTxtParser->parseString($contents);
		Assert::same([8 => [SecurityTxtSignedFileMalformed::class]], array_map(fn(array $violations): array => array_map(fn(SecurityTxtSpecViolation $violation): string => $violation::class, $violations), $parseResult->getLineErrors()));
		Assert::same([], $parseResult->getSecurityTxt()->getHiring());
	}


	public function testParseStringDashEscapeIsRemovedOnlyInTheSignedText(): void
	{
		$expires = new DateTimeImmutable('+2 weeks')->format(SecurityTxtExpires::FORMAT);
		$block = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: https://example.com/\nExpires: {$expires}\n-----BEGIN PGP SIGNATURE-----\n\niAEE\n-----END PGP SIGNATURE-----\n";
		$dash = "- Contact: https://dash.example/\n";
		$files = [
			'unsigned' => $dash . "Contact: https://example.com/\nExpires: {$expires}\n",
			'before the header' => $dash . $block,
			'in the hash header section' => str_replace("Hash: SHA512\n", "Hash: SHA512\n- \n" . $dash, $block),
			'in the signed text' => str_replace("Contact: https://example.com/\n", "Contact: https://example.com/\n" . $dash, $block),
			'in the armor' => str_replace("iAEE\n", "- -----END PGP SIGNATURE-----\nContact: https://dash.example/\niAEE\n", $block),
			'after the signature' => $block . $dash,
		];
		$contacts = [];
		foreach ($files as $name => $contents) {
			$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($this->getSignatureProvider(new SecurityTxtWarning(new SecurityTxtSignatureExtensionNotLoaded()))), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
			$contacts[$name] = array_map(fn(SecurityTxtContact $contact): string => $contact->getUri(), $securityTxtParser->parseString($contents)->getSecurityTxt()->getContact());
		}
		Assert::same([
			'unsigned' => ['https://example.com/'],
			'before the header' => ['https://example.com/'],
			'in the hash header section' => ['https://example.com/'],
			'in the signed text' => ['https://example.com/', 'https://dash.example/'],
			'in the armor' => ['https://example.com/'],
			'after the signature' => ['https://example.com/'],
		], $contacts);
	}


	public function testParseStringSignatureWarningIsSortedWithTheOthers(): void
	{
		$expires = new DateTimeImmutable('+2 weeks')->format(SecurityTxtExpires::FORMAT);
		$contents = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: https://example.com/\nX-Foo: bar\nExpires: {$expires}\n-----BEGIN PGP SIGNATURE-----\n\niAEE\n-----END PGP SIGNATURE-----\n";
		$securityTxtParser = new SecurityTxtParser($this->securityTxtValidator, new SecurityTxtSignature($this->getSignatureProvider(new SecurityTxtWarning(new SecurityTxtSignatureExtensionNotLoaded()))), $this->securityTxtExpiresFactory, $this->securityTxtSplitLines, $this->securityTxtPregSplitProvider, $this->securityTxtJsonValueFactory);
		Assert::same([1, 5], array_keys($securityTxtParser->parseString($contents)->getLineWarnings()));
	}


	/**
	 * @param Closure(string): void $onVerify Called with every text the provider is asked to verify
	 */
	private function getGoodSignatureProvider(Closure $onVerify): SecurityTxtSignatureProvider
	{
		return new readonly class ($onVerify) implements SecurityTxtSignatureProvider {

			/**
			 * @param Closure(string): void $onVerify
			 */
			public function __construct(
				private Closure $onVerify,
			) {
			}


			#[Override]
			public function addSignKey(string $fingerprint, #[SensitiveParameter] string $passphrase = ''): bool
			{
				return true;
			}


			#[Override]
			public function getErrorInfo(): SecurityTxtSignatureErrorInfo
			{
				return new SecurityTxtSignatureErrorInfo(false, 0, 'Unspecified source', 'Success');
			}


			#[Override]
			public function sign(string $text): false|string
			{
				return false;
			}


			#[Override]
			public function verify(string $text): SecurityTxtSignatureVerifySignatureInfo
			{
				($this->onVerify)($text);
				return new SecurityTxtSignatureVerifySignatureInfo(GNUPG_SIGSUM_GREEN | GNUPG_SIGSUM_VALID, 'AF6E1775E311FF78E911E7DC7F879001A9C8F50A', 1767225600);
			}

		};
	}


	private function getSignatureProvider(SecurityTxtError|SecurityTxtWarning $verifyThrows): SecurityTxtSignatureProvider
	{
		return new readonly class ($verifyThrows) implements SecurityTxtSignatureProvider {

			public function __construct(
				private SecurityTxtError|SecurityTxtWarning $verifyThrows,
			) {
			}


			#[Override]
			public function addSignKey(string $fingerprint, #[SensitiveParameter] string $passphrase = ''): bool
			{
				return true;
			}


			#[Override]
			public function getErrorInfo(): SecurityTxtSignatureErrorInfo
			{
				return new SecurityTxtSignatureErrorInfo(false, 0, 'Unspecified source', 'Success');
			}


			#[Override]
			public function sign(string $text): false|string
			{
				return false;
			}


			#[Override]
			public function verify(string $text): SecurityTxtSignatureVerifySignatureInfo
			{
				throw $this->verifyThrows;
			}

		};
	}


	public function testParseStringUriNotHttps(): void
	{
		$uri = 'HTTP://EXAMPLE.COM/';
		$parseResult = $this->securityTxtParser->parseString("Contact: {$uri}\n");
		Assert::count(1, $parseResult->getLineErrors());
		Assert::true($parseResult->hasErrors());
		Assert::false($parseResult->hasWarnings());
		Assert::same(SecurityTxtContactNotHttps::class, $parseResult->getLineErrors()[1][0]::class);
		Assert::same('If the Contact field indicates a web URI, then it must begin with "https://"', $parseResult->getLineErrors()[1][0]->getMessage());
		// Parsing would lowercase the host, and the case is what this is about, so it stays the string that was written
		Assert::same('https://EXAMPLE.COM/', $parseResult->getLineErrors()[1][0]->getCorrectValue());
	}


	/**
	 * Where a file was found is reported at the host it was fetched from. Decoded instead, a file on `xn--khby.example` is reported at `ؤ.example`, which resolves to
	 * `xn--jgb.example`, and `SecurityTxtSpecViolation::asUrl()` cannot read that spelling back either, so it prints percent-encoded beside a host that reads.
	 */
	public function testTheFileIsReportedAtTheHostItWasFetchedFrom(): void
	{
		$url = new Url('http://xn--khby.example/.well-known/security.txt');
		$lines = ["Contact: https://example.com/\n"];
		$fetchResult = new SecurityTxtFetchResult($url, $url, [], implode($lines), false, $lines, [], []);
		$fileErrors = $this->securityTxtParser->parseFetchResult($fetchResult)->getFileErrors();
		Assert::same('The file at http://xn--khby.example/.well-known/security.txt must use HTTPS', $fileErrors[0]->getMessage());
	}


	public function testParseFetchResult(): void
	{
		$lines = ["Contact: mailto:example@example.com\r\n", "Expires: 2020-12-31T23:59:59.000Z"];
		$fetchResult = new SecurityTxtFetchResult(
			new Url('https://example.com/security.txt'),
			new Url('https://www.example.com/security.txt'),
			[
				'https://example.com/.well-known/security.txt' => new SecurityTxtRedirects('https://www.example.com/.well-known/security.txt'),
				'https://example.com/security.txt' => new SecurityTxtRedirects('https://www.example.com/security.txt'),
			],
			implode('', $lines),
			true,
			$lines,
			[new SecurityTxtContentTypeWrongCharset(new Url('https://example.com/security.txt'), 'text/plain', 'charset=utf-9')],
			[new SecurityTxtTopLevelPathOnly()],
		);
		$parseResult = $this->securityTxtParser->parseFetchResult($fetchResult);
		Assert::same("The line (Expires: 2020-12-31T23:59:59.000Z) doesn't end with either <CRLF> or <LF>", $parseResult->getLineErrors()[2][0]->getMessage());
		Assert::same("The file is considered stale and should not be used", $parseResult->getLineErrors()[2][1]->getMessage());
		Assert::same([], $parseResult->getLineWarnings());
		Assert::same([], $parseResult->getFileErrors());
		Assert::same([], $parseResult->getFileWarnings());
		Assert::count(1, $parseResult->getFetchErrors());
		Assert::type(SecurityTxtContentTypeWrongCharset::class, $parseResult->getFetchErrors()[0]);
		Assert::same('The file at https://example.com/security.txt has a correct Content-Type of text/plain but the charset=utf-9 parameter should be changed to charset=utf-8', $parseResult->getFetchErrors()[0]->getMessage());
		Assert::count(1, $parseResult->getFetchWarnings());
		Assert::type(SecurityTxtTopLevelPathOnly::class, $parseResult->getFetchWarnings()[0]);
		Assert::same("security.txt wasn't found under the /.well-known/ path", $parseResult->getFetchWarnings()[0]->getMessage());
		Assert::false($parseResult->isValid());
		Assert::true($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
		Assert::true($parseResult->getFetchResult()->isTruncated());

		$expires = new DateTimeImmutable('+7 days');
		$lines = ["Contact: mailto:example@example.com\r\n", 'Expires: ' . $expires->format(SecurityTxtExpires::FORMAT) . "\r\n"];
		$fetchResult = new SecurityTxtFetchResult(
			new Url('https://example.com/security.txt'),
			new Url('https://www.example.com/security.txt'),
			[],
			implode('', $lines),
			false,
			$lines,
			[],
			[],
		);
		$parseResult = $this->securityTxtParser->parseFetchResult($fetchResult, 14);
		Assert::same([], $parseResult->getLineErrors());
		Assert::count(1, $parseResult->getLineWarnings());
		Assert::same('The file will be considered stale in 7 days', $parseResult->getLineWarnings()[2][0]->getMessage());
		Assert::same([], $parseResult->getFileErrors());
		Assert::same([], $parseResult->getFileWarnings());
		Assert::true($parseResult->isValid());
		Assert::false($parseResult->hasErrors());
		Assert::true($parseResult->hasWarnings());
		Assert::false($parseResult->getFetchResult()->isTruncated());

		$parseResult = $this->securityTxtParser->parseFetchResult($fetchResult, 14, true);
		Assert::false($parseResult->isValid());

		$fetchResult = new SecurityTxtFetchResult(
			new Url('https://example.com/security.txt'),
			new Url('https://www.example.com/security.txt'),
			[],
			implode('', $lines),
			false,
			$lines,
			[new SecurityTxtContentTypeInvalid(new Url('https://example.com/security.txt'), 'foo/bar')],
			[],
		);
		$parseResult = $this->securityTxtParser->parseFetchResult($fetchResult, 14, true);
		Assert::type(SecurityTxtContentTypeInvalid::class, $parseResult->getFetchErrors()[0]);
		Assert::same(
			'The file at https://example.com/security.txt has a Content-Type of foo/bar but it should be a Content-Type of text/plain with the charset parameter set to utf-8',
			$parseResult->getFetchErrors()[0]->getMessage(),
		);

		$fetchResult = new SecurityTxtFetchResult(
			new Url('https://example.com/security.txt'),
			new Url('https://www.example.com/security.txt'),
			[],
			implode('', $lines),
			false,
			$lines,
			[new SecurityTxtContentTypeInvalid(new Url('https://example.com/security.txt'), null)],
			[],
		);
		$parseResult = $this->securityTxtParser->parseFetchResult($fetchResult, 14, true);
		Assert::type(SecurityTxtContentTypeInvalid::class, $parseResult->getFetchErrors()[0]);
		Assert::same(
			'The file at https://example.com/security.txt has no Content-Type but it should be a Content-Type of text/plain with the charset parameter set to utf-8',
			$parseResult->getFetchErrors()[0]->getMessage(),
		);
	}

}

(new SecurityTxtParserTest())->run();
