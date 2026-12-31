<?php
/**
 * @testCase
 * @noinspection PhpUnhandledExceptionInspection
 */
declare(strict_types = 1);

namespace Spaze\SecurityTxt\Json;

use ArgumentCountError;
use BackedEnum;
use DateInterval;
use DateTimeImmutable;
use LogicException;
use ReflectionClass;
use ReflectionNamedType;
use ReflectionParameter;
use Spaze\SecurityTxt\Check\Exceptions\SecurityTxtCannotParseJsonException;
use Spaze\SecurityTxt\Check\SecurityTxtCheckHostResult;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotOpenUrlContentEncodingException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotOpenUrlException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtCannotParseHostnameException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtFetcherException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostIpAddressInvalidException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostIpAddressNotFoundException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostIpAddressNotPublicException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtHostNotFoundException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtNoLocationHeaderException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtNotFoundException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtNotFoundWrongUrlStructureException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtOnlyIpv6HostButIpv6DisabledException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtTooManyRedirectsException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtUrlNotFoundException;
use Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtUrlUnsupportedSchemeException;
use Spaze\SecurityTxt\Fetcher\SecurityTxtFetchResult;
use Spaze\SecurityTxt\Fetcher\SecurityTxtIpAddressType;
use Spaze\SecurityTxt\Fetcher\SecurityTxtRedirects;
use Spaze\SecurityTxt\Fields\SecurityTxtField;
use Spaze\SecurityTxt\Parser\SecurityTxtSplitLines;
use Spaze\SecurityTxt\Parser\SplitProviders\SecurityTxtPregSplitProvider;
use Spaze\SecurityTxt\SecurityTxt;
use Spaze\SecurityTxt\SecurityTxtHost;
use Spaze\SecurityTxt\SecurityTxtValidationLevel;
use Spaze\SecurityTxt\Violations\SecurityTxtBugBountyWrongCase;
use Spaze\SecurityTxt\Violations\SecurityTxtBugBountyWrongValue;
use Spaze\SecurityTxt\Violations\SecurityTxtCanonicalUriMismatch;
use Spaze\SecurityTxt\Violations\SecurityTxtContactNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtContentTypeWrongCharset;
use Spaze\SecurityTxt\Violations\SecurityTxtCsafNotHttps;
use Spaze\SecurityTxt\Violations\SecurityTxtCsafNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtCsafWrongFile;
use Spaze\SecurityTxt\Violations\SecurityTxtHiringNotHttps;
use Spaze\SecurityTxt\Violations\SecurityTxtMultipleBugBounty;
use Spaze\SecurityTxt\Violations\SecurityTxtNoContact;
use Spaze\SecurityTxt\Violations\SecurityTxtNotUriReason;
use Spaze\SecurityTxt\Violations\SecurityTxtPolicyNotHttps;
use Spaze\SecurityTxt\Violations\SecurityTxtPolicyNotUri;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesCommonMistake;
use Spaze\SecurityTxt\Violations\SecurityTxtPreferredLanguagesCommonMistakeReason;
use Spaze\SecurityTxt\Violations\SecurityTxtSpecViolation;
use Spaze\SecurityTxt\Violations\SecurityTxtTopLevelDiffers;
use Spaze\SecurityTxt\Violations\SecurityTxtTopLevelPathOnly;
use Spaze\SecurityTxt\Violations\SecurityTxtWellKnownPathOnly;
use Tester\Assert;
use Tester\TestCase;
use Throwable;
use Uri\WhatWg\Url;
use ValueError;

require __DIR__ . '/../bootstrap.php';

final class SecurityTxtJsonTest extends TestCase
{

	private SecurityTxtJson $securityTxtJson;


	public function __construct()
	{
		$this->securityTxtJson = new SecurityTxtJson(new SecurityTxtSplitLines(new SecurityTxtPregSplitProvider()));
	}


	public function testCreateViolationsFromJsonValues(): void
	{
		Assert::same([], $this->securityTxtJson->createViolationsFromJsonValues([]));
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues(['string']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([[]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => 303]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => 'foo bar']]);
		}, SecurityTxtCannotParseJsonException::class, "Cannot parse JSON: class foo bar doesn't exist");
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => DateTimeImmutable::class]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: params is missing or not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => DateTimeImmutable::class, 'params' => 'string']]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: params is missing or not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => DateTimeImmutable::class, 'params' => []]]);
		}, SecurityTxtCannotParseJsonException::class, sprintf("Cannot parse JSON: class %s doesn't extend %s", DateTimeImmutable::class, SecurityTxtSpecViolation::class));
		$e = Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtPolicyNotHttps::class, 'params' => []]]);
		}, SecurityTxtCannotParseJsonException::class, sprintf('Cannot parse JSON: Cannot create an object of class %s', SecurityTxtPolicyNotHttps::class));
		Assert::type(ArgumentCountError::class, $e?->getPrevious());
		Assert::equal([new SecurityTxtNoContact()], $this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtNoContact::class, 'params' => []]]));
	}


	public function testCreateViolationsFromJsonValuesCannotForgeAFormat(): void
	{
		// The reason is an enum case on the wire, so JSON that carries format text instead of a case value fails from() inside the guard and never reaches vsprintf()
		$e = Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([[
				'class' => SecurityTxtPreferredLanguagesCommonMistake::class,
				'params' => [1, 'cz', 'cs', "forged, \033[2J wiped your terminal because %s"],
			]]);
		}, SecurityTxtCannotParseJsonException::class, sprintf('Cannot parse JSON: Cannot create an object of class %s', SecurityTxtPreferredLanguagesCommonMistake::class));
		Assert::type(ValueError::class, $e?->getPrevious());
		// A format and values that disagree fail in vsprintf() with a ValueError wrapped the same way, so pin the one that means the reason gate refused the value
		Assert::contains('not a valid backing value', $e?->getPrevious()?->getMessage() ?? '');
		// A forged format with no placeholders would construct fine if the gate ever went away, because no argument count mismatch would catch it
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([[
				'class' => SecurityTxtPreferredLanguagesCommonMistake::class,
				'params' => [1, 'cz', 'cs', 'forged with no placeholders at all'],
			]]);
		}, SecurityTxtCannotParseJsonException::class, sprintf('Cannot parse JSON: Cannot create an object of class %s', SecurityTxtPreferredLanguagesCommonMistake::class));
		$violations = $this->securityTxtJson->createViolationsFromJsonValues([[
			'class' => SecurityTxtPreferredLanguagesCommonMistake::class,
			'params' => [1, 'cz', 'cs', SecurityTxtPreferredLanguagesCommonMistakeReason::CzechUsesCsNotCz->value],
		]]);
		Assert::same('The language tag #1 cz in the Preferred-Languages field is not correct, the code for the Czech language is cs', $violations[0]->getMessage());
	}


	/**
	 * A violation stored before it carried why the value is not a URI is read back saying only that it is not, the value is not checked again to find out.
	 */
	public function testNotUriStoredWithoutTheReason(): void
	{
		$violations = $this->securityTxtJson->createViolationsFromJsonValues([[
			'class' => SecurityTxtContactNotUri::class,
			'params' => ['foo@example.com'],
		]]);
		Assert::same("The Contact value (foo@example.com) isn't a valid URI", $violations[0]->getMessage());
		Assert::same('Use a URI as the value', $violations[0]->getHowToFix());
		Assert::null($violations[0]->getCorrectValue());
	}


	/**
	 * The reason goes on the wire as its case value, and the character it names as the value itself, which is all a replay reads to say it again.
	 */
	public function testSerializeNotUriThenCreateFromJsonValues(): void
	{
		$violation = new SecurityTxtPolicyNotUri('https://example.com/a|b', SecurityTxtNotUriReason::Character, null, '|');
		$json = json_encode([$violation]);
		assert(is_string($json));
		$decoded = json_decode($json, true);
		assert(is_array($decoded) && is_array($decoded[0]));
		Assert::same(['https://example.com/a|b', 'character', null, '|'], $decoded[0]['params']);
		$violations = $this->securityTxtJson->createViolationsFromJsonValues(array_values($decoded));
		Assert::same("The Policy value (https://example.com/a|b) doesn't follow the URI syntax described in RFC 3986, it contains |, which has to be percent-encoded", $violations[0]->getMessage());
		Assert::same('Percent-encode it as %7C', $violations[0]->getHowToFix());
	}


	public function testSerializePreferredLanguagesCommonMistakeThenCreateFromJsonValues(): void
	{
		$violation = new SecurityTxtPreferredLanguagesCommonMistake(2, 'cz-CZ', 'cs-CZ', SecurityTxtPreferredLanguagesCommonMistakeReason::CzechUsesCsNotCz);
		$json = json_encode([$violation]);
		assert(is_string($json));
		$decoded = json_decode($json, true);
		assert(is_array($decoded));
		assert(is_array($decoded[0]));
		// The params are all that a replay reads, and they carry the case value, not the format the case maps to; the rendered message is serialized too, but only read by people
		Assert::same([2, 'cz-CZ', 'cs-CZ', 'czech-uses-cs-not-cz'], $decoded[0]['params']);
		$violations = $this->securityTxtJson->createViolationsFromJsonValues(array_values($decoded));
		Assert::same($violation->getMessage(), $violations[0]->getMessage());
		Assert::same(json_encode([$violations[0]]), $json);
	}


	public function testSerializeViolationsThenCreateFromJsonValues(): void
	{
		$json = json_encode([
			new SecurityTxtContactNotUri('le big mac', SecurityTxtNotUriReason::SchemeMissing),
			new SecurityTxtHiringNotHttps('http://example.com/'),
			new SecurityTxtCsafNotUri('with cheese', SecurityTxtNotUriReason::SchemeMissing),
			new SecurityTxtCsafNotHttps('http://example.com/bar.txt'),
			new SecurityTxtCsafWrongFile('https://example.com/foo/bar.txt'),
			new SecurityTxtBugBountyWrongCase('false'),
			new SecurityTxtBugBountyWrongValue('cash only'),
			new SecurityTxtMultipleBugBounty(),
		]);
		assert(is_string($json));
		$decoded = json_decode($json, true);
		assert(is_array($decoded));
		$violations = $this->securityTxtJson->createViolationsFromJsonValues(array_values($decoded));
		Assert::same("The Contact value (le big mac) doesn't follow the URI syntax described in RFC 3986, the scheme is missing", $violations[0]->getMessage());
		Assert::same('If the Hiring field indicates a web URI, then it must begin with "https://"', $violations[1]->getMessage());
		Assert::same("The CSAF value (with cheese) doesn't follow the URI syntax described in RFC 3986, the scheme is missing", $violations[2]->getMessage());
		Assert::same('If the CSAF field indicates a web URI, then it must begin with "https://"', $violations[3]->getMessage());
		Assert::same('The file with the Common Security Advisory Framework (CSAF) metadata currently located at https://example.com/foo/bar.txt must be called provider-metadata.json', $violations[4]->getMessage());
		Assert::same('The first letter of the Bug-Bounty field value false should be uppercase', $violations[5]->getMessage());
		Assert::same('The value of the Bug-Bounty field (cash only) should be either True or False', $violations[6]->getMessage());
		Assert::same('The Bug-Bounty field must not appear more than once', $violations[7]->getMessage());
	}


	/**
	 * @return array<class-string<SecurityTxtSpecViolation>, array{0:SecurityTxtSpecViolation}>
	 */
	public function getViolations(): array
	{
		$files = glob(__DIR__ . '/../../src/Violations/*.php');
		assert(is_array($files));
		$namespace = (new ReflectionClass(SecurityTxtSpecViolation::class))->getNamespaceName();
		$violations = [];
		foreach ($files as $file) {
			$class = $namespace . '\\' . basename($file, '.php');
			assert(class_exists($class));
			$reflection = new ReflectionClass($class);
			// The directory also holds support types like the reason enum, and only violations can be instantiated and replayed
			if ($reflection->isAbstract() || !$reflection->isSubclassOf(SecurityTxtSpecViolation::class)) {
				continue;
			}
			$params = [];
			foreach ($reflection->getConstructor()?->getParameters() ?? [] as $parameter) {
				$params[] = $this->getConstructorParamValue($class, $parameter);
			}
			$violation = $reflection->newInstanceArgs($params);
			$violations[$violation::class] = [$violation];
		}
		assert($violations !== []); // Would be empty and the test would pass without testing anything if the path above was wrong
		return $violations;
	}


	/**
	 * @return string|int|bool|list<string>|BackedEnum|Url|SecurityTxtHost|SecurityTxtFetcherException
	 */
	private function getConstructorParamValue(string $class, ReflectionParameter $parameter): string|int|bool|array|BackedEnum|Url|SecurityTxtHost|SecurityTxtFetcherException
	{
		// A field name is used for all strings because some violations read the value as a field name, and the constructor doesn't say which ones
		$string = SecurityTxtField::Contact->value;
		$type = (string)$parameter->getType();
		// An enum param takes a case, which goes on the wire as its backing value and comes back as the case, so any one proves the round trip, and the first is used, of a
		// nullable one too
		$enum = ltrim($type, '?');
		if (is_subclass_of($enum, BackedEnum::class)) {
			$cases = $enum::cases();
			assert($cases !== []);
			return $cases[0];
		}
		return match ($type) {
			'string', '?string' => $string,
			'int', '?int' => 303,
			'bool' => true,
			'array' => [$string],
			// A URL and a host are spelled onto the wire by the base and read back by their declared type, the way a violation the library builds one for is replayed. Both
			// nullable spellings too, since `getName()` strips the `?` where it matters and a violation naming a URL that may be absent is the natural shape for one
			Url::class, '?' . Url::class => new Url('https://example.com/security.txt'),
			SecurityTxtHost::class, '?' . SecurityTxtHost::class => new SecurityTxtHost(new Url("https://h\u{E1}\u{10D}ky.example/")),
			// An exception is stored as the class and the call that built it, and comes back as itself, its URLs and host reading the same either side
			'?' . SecurityTxtFetcherException::class => new SecurityTxtCannotOpenUrlContentEncodingException(
				new Url("https://h\u{E1}\u{10D}ky.example/security.txt"),
				new SecurityTxtRedirects('https://example.com/security.txt'),
				'192.0.2.1',
				SecurityTxtIpAddressType::V4,
				"\xFF gzip",
			),
			// Any other object would reach `json_encode()` with nothing public on it and be stored as `{}`, which no violation could be recreated from
			default => throw new LogicException(sprintf('%s::__construct() has the $%s param of an unsupported type %s', $class, $parameter->getName(), $type)),
		};
	}


	/**
	 * @dataProvider getViolations
	 */
	public function testSerializeViolationThenCreateFromJsonValues(SecurityTxtSpecViolation $violation): void
	{
		$encoded = json_encode([$violation]);
		assert(is_string($encoded));
		$decoded = json_decode($encoded, true);
		assert(is_array($decoded));
		$replayed = $this->securityTxtJson->createViolationsFromJsonValues(array_values($decoded));
		// Compared by what it stores and says, which is everything a violation answers: one that carries an exception gets one the decoder built, with its own file, line and
		// trace, so the objects themselves cannot be equal
		Assert::same($encoded, json_encode($replayed));
		Assert::same([$violation->getMessage(), $violation->getHowToFix()], [$replayed[0]->getMessage(), $replayed[0]->getHowToFix()]);
	}


	public function testCreateFetchResultFromJsonValues(): void
	{
		$lines = ["Contact: mailto:example@example.com\r\n", "Expires: 2030-12-31T23:59:59.000Z\r\n", "Preferred-Languages: en; cs"];
		$result = new SecurityTxtFetchResult(
			new Url('https://example.com/security.txt'),
			new Url('https://www.example.com/security.txt'),
			[
				'https://example.com/.well-known/security.txt' => new SecurityTxtRedirects('https://www.example.com/.well-known/security.txt'),
				'https://example.com/security.txt' => new SecurityTxtRedirects('https://www.example.com/security.txt'),
			],
			implode($lines),
			$lines,
			[new SecurityTxtContentTypeWrongCharset(new Url('https://example.com/security.txt'), 'text/plain', null)],
			[new SecurityTxtTopLevelPathOnly()],
		);
		$encoded = json_encode($result);
		assert(is_string($encoded));
		$decoded = json_decode($encoded, true);
		assert(is_array($decoded));
		$actualResult = $this->securityTxtJson->createFetchResultFromJsonValues($decoded);
		// Assert::equal() compares objects cast to arrays and a Uri\WhatWg\Url casts to an empty one, so the URL fields are pinned by the string comparisons and the byte comparison below
		Assert::equal($result, $actualResult);
		Assert::same($result->getConstructedUrl()->toUnicodeString(), $actualResult->getConstructedUrl()->toUnicodeString());
		Assert::same($result->getFinalUrl()->toUnicodeString(), $actualResult->getFinalUrl()->toUnicodeString());
		Assert::same($encoded, json_encode($actualResult));
	}


	public function testAFetchResultKeepsWhyThereIsNoFileAtTheTopLevel(): void
	{
		$url = new Url('https://example.com/.well-known/security.txt');
		$topLevelUrl = new Url('https://example.com/security.txt');
		$reasons = [
			'there is one' => null,
			'not found' => new SecurityTxtWellKnownPathOnly(),
			'a failure' => new SecurityTxtWellKnownPathOnly(new SecurityTxtCannotOpenUrlException($topLevelUrl, new SecurityTxtRedirects('https://example.com/foo'), '192.0.2.1', SecurityTxtIpAddressType::V4, 'Timeout')),
			'too long' => new SecurityTxtWellKnownPathOnly(null, true),
		];
		$expected = $replayed = [];
		foreach ($reasons as $name => $reason) {
			$encoded = json_encode(new SecurityTxtFetchResult($url, $url, [], '', [], [], [], $reason));
			assert(is_string($encoded));
			$decoded = json_decode($encoded, true);
			assert(is_array($decoded));
			$result = $this->securityTxtJson->createFetchResultFromJsonValues($decoded);
			$expected[$name] = [$reason?->getMessage(), $reason?->getHowToFix(), [], $encoded];
			$replayed[$name] = [$result->getWellKnownPathOnly()?->getMessage(), $result->getWellKnownPathOnly()?->getHowToFix(), $result->getWarnings(), json_encode($result)];
		}
		Assert::same($expected, $replayed);
	}


	/**
	 * The URLs a result was fetched from are stored the way this library spells one, which for a host whose punycode does not survive decoding is its A-labels. Decoded
	 * instead, `https://xn--khby.example/` is written as `https://ؤ.example/`, which names a host nothing resolved, and reading it back refuses it as not a URL this library
	 * writes, taking a whole stored result down with it rather than the one field.
	 */
	public function testAFetchResultOnAHostThatDoesNotDecodeSurvivesStorage(): void
	{
		$url = new Url('https://xn--khby.example/.well-known/security.txt');
		$encoded = json_encode(new SecurityTxtFetchResult($url, $url, [], '', [], [], []));
		assert(is_string($encoded));
		Assert::contains('xn--khby.example', $encoded);
		$decoded = json_decode($encoded, true);
		assert(is_array($decoded));
		$replayed = $this->securityTxtJson->createFetchResultFromJsonValues($decoded);
		Assert::same($url->toAsciiString(), $replayed->getConstructedUrl()->toAsciiString());
		Assert::same($url->toAsciiString(), $replayed->getFinalUrl()->toAsciiString());
	}


	/**
	 * `json_encode()` refuses malformed UTF-8, so the one file the parser names `SecurityTxtContentNotUtf8` for could not be stored at all. Bytes and lines, and the
	 * `SecurityTxtTopLevelDiffers` carrying the same bytes.
	 */
	public function testAFetchResultOfAFileThatIsNotUtf8SurvivesStorage(): void
	{
		$lines = ["Contact: mailto:security@example.com\n", "Expires: 2030-01-01T00:00:00Z\n", "# Kontakt: Michal \xA9pa\xE8ek\n"]; // Š and č as ISO-8859-2 writes them
		$url = new Url('https://example.com/.well-known/security.txt');
		$differs = new SecurityTxtTopLevelDiffers(implode($lines), $lines[0]);
		$result = new SecurityTxtFetchResult($url, $url, [], implode($lines), $lines, [], [$differs]);
		$encoded = json_encode($result);
		Assert::true(is_string($encoded), json_last_error_msg());
		assert(is_string($encoded));
		$decoded = json_decode($encoded, true);
		assert(is_array($decoded));
		// The plain key gone, which is what a reader from before the twin refuses rather than misreads
		Assert::hasNotKey('contents', $decoded);
		Assert::same(base64_encode(implode($lines)), $decoded['contentsBase64']);
		$warnings = $decoded['warnings'];
		assert(is_array($warnings));
		$warning = $warnings[0];
		assert(is_array($warning));
		Assert::hasNotKey('params', $warning);
		Assert::same([base64_encode(implode($lines)), base64_encode($lines[0])], $warning['paramsBase64']);
		$replayed = $this->securityTxtJson->createFetchResultFromJsonValues($decoded);
		Assert::same(implode($lines), $replayed->getContents());
		foreach ($lines as $i => $line) {
			Assert::same($line, $replayed->getLine($i + 1));
		}
		Assert::null($replayed->getLine(count($lines) + 1));
		$replayedWarning = $replayed->getWarnings()[0];
		Assert::type(SecurityTxtTopLevelDiffers::class, $replayedWarning);
		assert($replayedWarning instanceof SecurityTxtTopLevelDiffers);
		Assert::same(implode($lines), $replayedWarning->getWellKnownContents());
		Assert::same($lines[0], $replayedWarning->getTopLevelContents());
		Assert::same($encoded, json_encode($replayed));
	}


	public function testCreateFetchResultFromJsonValuesErrors(): void
	{
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues([]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: class is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => 808]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: class is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => DateTimeImmutable::class]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: class is not ' . SecurityTxtFetchResult::class);
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: constructedUrl is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 303]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: constructedUrl is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'url']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: constructedUrl is not a URL');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'HTTPS://url.example/']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: constructedUrl is not a URL');
		// A URL that serializes back as something else, here with the path a parse adds, would replay as a URL nobody stored. A-labels are not that: they are a spelling this
		// library writes, for a host whose punycode does not survive decoding, and the same rule reads one here as reads one out of the constructor params
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: constructedUrl is not a URL');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: finalUrl is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 808]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: finalUrl is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'url2']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: finalUrl is not a URL');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: redirects is not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => 'string']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: redirects is not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => []]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: contents is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => [], 'contents' => 303]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: contents is not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => [], 'contents' => '303']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: errors is not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => [], 'contents' => '303', 'errors' => true]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: errors is not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => [], 'contents' => '303', 'errors' => []]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: warnings is not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => [], 'contents' => '303', 'errors' => [], 'warnings' => 'none']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: warnings is not an array');
		$values = ['class' => SecurityTxtFetchResult::class, 'constructedUrl' => 'https://url.example/', 'finalUrl' => 'https://url2.example/', 'redirects' => [], 'contents' => '303', 'errors' => [], 'warnings' => []];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createFetchResultFromJsonValues($values + ['wellKnownPathOnly' => true]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: wellKnownPathOnly > class is missing or not a string');
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createFetchResultFromJsonValues($values + ['wellKnownPathOnly' => new SecurityTxtTopLevelPathOnly()->jsonSerialize()]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: wellKnownPathOnly is not ' . SecurityTxtWellKnownPathOnly::class);
		Assert::null($this->securityTxtJson->createFetchResultFromJsonValues($values)->getWellKnownPathOnly());
	}


	/**
	 * @return array<class-string<SecurityTxtFetcherException>, array{0:SecurityTxtFetcherException}>
	 */
	public function getExceptions(): array
	{
		// A host outside ASCII, because a host reads as itself where a string is encoded, so these are the rows that notice if a replay stops turning the wire's string back
		// into a host and the same failure starts saying `h%C3%A1%C4%8Dky.example` from a cache and `háčky.example` live
		$host = new SecurityTxtHost(new Url("https://h\u{E1}\u{10D}ky.example/"));
		return [
			SecurityTxtHostNotFoundException::class => [
				new SecurityTxtHostNotFoundException(new Url('https://example.com/.well-known/security.txt'), $host),
			],
			SecurityTxtHostIpAddressNotFoundException::class => [
				new SecurityTxtHostIpAddressNotFoundException(new Url('https://example.com/.well-known/security.txt'), $host),
			],
			SecurityTxtOnlyIpv6HostButIpv6DisabledException::class => [
				new SecurityTxtOnlyIpv6HostButIpv6DisabledException($host, '2001:DB8::1', new Url('https://example.com/.well-known/security.txt')),
			],
			SecurityTxtHostIpAddressInvalidException::class => [
				new SecurityTxtHostIpAddressInvalidException($host, '1.1.1.0', SecurityTxtIpAddressType::V6, new Url('https://example.com/.well-known/security.txt')),
			],
			SecurityTxtHostIpAddressNotPublicException::class => [
				new SecurityTxtHostIpAddressNotPublicException($host, '127.0.0.1', new Url('https://example.com/.well-known/security.txt')),
			],
			SecurityTxtTooManyRedirectsException::class => [
				new SecurityTxtTooManyRedirectsException(new Url('https://example.com'), new SecurityTxtRedirects('https://example.com', 'https://www.example.com'), 1),
			],
			SecurityTxtCannotOpenUrlException::class => [
				new SecurityTxtCannotOpenUrlException(
					new Url('https://example.com/.well-known/security.txt'),
					new SecurityTxtRedirects('https://redir1.example/'),
					'2001:DB8::1',
					SecurityTxtIpAddressType::V6,
					'Could not connect to server',
				),
			],
			SecurityTxtNotFoundException::class => [
				new SecurityTxtNotFoundException([
					'https://1.example/' => [
						'ip' => '192.0.2.1',
						'type' => SecurityTxtIpAddressType::V4->value,
						'code' => 200,
						'redirects' => ['https://redir1.example/'],
						'html' => false,
						'truncated' => true,
					],
					'https://2.example/' => [
						'ip' => '2001:DB8::2',
						'type' => SecurityTxtIpAddressType::V6->value,
						'code' => 200,
						'redirects' => ['https://redir1.example/'],
						'html' => false,
						'truncated' => false,
					],
				], new Url('https://1.example/')),
			],
		];
	}


	/**
	 * @dataProvider getExceptions
	 */
	public function testCreateFetcherExceptionFromJsonValues(SecurityTxtFetcherException $exception): void
	{
		$encoded = json_encode(['error' => $exception]);
		assert(is_string($encoded));
		$decoded = json_decode($encoded, true);
		assert(is_array($decoded));
		$exceptionFromJson = $this->securityTxtJson->createFetcherExceptionFromJsonValues($decoded);
		Assert::type($exception::class, $exceptionFromJson);
		Assert::same($exception->getMessage(), $exceptionFromJson->getMessage());
		if ($exception instanceof SecurityTxtNotFoundException) {
			assert($exceptionFromJson instanceof SecurityTxtNotFoundException);
			Assert::same($exception->getIpAddresses(), $exceptionFromJson->getIpAddresses());
			Assert::same($exception->getSecurityTxtUrls(), $exceptionFromJson->getSecurityTxtUrls());
		}
	}


	/**
	 * A blob from a shape this decoder does not know says so, rather than failing on whichever field happened to move, and is refused, never read in part.
	 */
	public function testCreateFromJsonValuesRefusesAShapeFromTheFuture(): void
	{
		$newer = SecurityTxtJson::FORMAT_VERSION + 1;
		Assert::throws(function () use ($newer): void {
			$this->securityTxtJson->createCheckHostResultFromJsonValues(['class' => SecurityTxtCheckHostResult::class, 'formatVersion' => $newer]);
		}, SecurityTxtCannotParseJsonException::class, sprintf('Cannot parse JSON: formatVersion is %s, this version reads up to %s', $newer, SecurityTxtJson::FORMAT_VERSION));
		Assert::throws(function () use ($newer): void {
			$this->securityTxtJson->createFetchResultFromJsonValues(['class' => SecurityTxtFetchResult::class, 'formatVersion' => $newer]);
		}, SecurityTxtCannotParseJsonException::class, sprintf('Cannot parse JSON: formatVersion is %s, this version reads up to %s', $newer, SecurityTxtJson::FORMAT_VERSION));
		Assert::throws(function (): void {
			$this->securityTxtJson->createCheckHostResultFromJsonValues(['class' => SecurityTxtCheckHostResult::class, 'formatVersion' => '1']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: formatVersion is not an int');
		// The version this release writes is read back without complaint, and the check happens before any field is looked at
		Assert::throws(function (): void {
			$this->securityTxtJson->createCheckHostResultFromJsonValues(['class' => SecurityTxtCheckHostResult::class, 'formatVersion' => SecurityTxtJson::FORMAT_VERSION]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: host is not set or not a string');
	}


	/**
	 * @return array<string, array{0:string}>
	 */
	public function getContentsAStoredResultCarries(): array
	{
		return [
			'a file' => ["Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n"],
			'a file that is nothing but Base64 alphabet' => ['Expires'],
			'no file' => [''],
		];
	}


	/**
	 * `checkFormatVersion()` lets an older shape through, so a result stored under the plain key reads as it was written, and a consumer keeps stored results for weeks.
	 *
	 * @dataProvider getContentsAStoredResultCarries
	 */
	public function testCreateFromJsonValuesReadsAShapeFromThePastAsItWasWritten(string $contents): void
	{
		// What 3.0.0 wrote, and what 2.x wrote, which carried no version at all
		foreach ([['formatVersion' => 1], []] as $version) {
			$stored = $version + [
				'class' => SecurityTxtFetchResult::class,
				'constructedUrl' => 'https://example.com/.well-known/security.txt',
				'finalUrl' => 'https://example.com/.well-known/security.txt',
				'redirects' => [],
				'contents' => $contents,
				'isTruncated' => false,
				'errors' => [],
				'warnings' => [],
			];
			$replayed = $this->securityTxtJson->createFetchResultFromJsonValues($stored);
			Assert::same($contents, $replayed->getContents());
		}
	}


	/**
	 * @return array<string, array{0:array<string, mixed>, 1:string}>
	 */
	public function getContentsTheWireCannotRebuild(): array
	{
		return [
			'neither key' => [[], 'contents is not a string'],
			'contents not a string' => [['contents' => 303], 'contents is not a string'],
			'contentsBase64 not a string' => [['contentsBase64' => 303], 'contentsBase64 is neither a string nor an array'],
			'both keys' => [['contents' => 'Expires', 'contentsBase64' => 'RXhwaXJlcw=='], 'contents and contentsBase64 are both set'],
			'both keys, the plain one null' => [['contents' => null, 'contentsBase64' => 'RXhwaXJlcw=='], 'contents and contentsBase64 are both set'],
			'contentsBase64 null' => [['contentsBase64' => null], 'contentsBase64 is neither a string nor an array'],
			'not Base64' => [['contentsBase64' => 'not Base64!'], 'contentsBase64 is not Base64 as this library writes it'],
			'Base64 with the padding left off' => [['contentsBase64' => 'qQ'], 'contentsBase64 is not Base64 as this library writes it'],
			'Base64 with a newline in it' => [['contentsBase64' => "qQ==\n"], 'contentsBase64 is not Base64 as this library writes it'],
		];
	}


	/**
	 * Strict `base64_decode()` still takes padding left off and whitespace put in, two spellings for one value, refused like a URL spelled some other way.
	 *
	 * @param array<string, mixed> $contents
	 * @dataProvider getContentsTheWireCannotRebuild
	 */
	public function testCreateFetchResultFromJsonValuesRefusesContentsItCannotRebuild(array $contents, string $message): void
	{
		Assert::throws(function () use ($contents): void {
			$this->securityTxtJson->createFetchResultFromJsonValues($contents + [
				'class' => SecurityTxtFetchResult::class,
				'formatVersion' => SecurityTxtJson::FORMAT_VERSION,
				'constructedUrl' => 'https://example.com/.well-known/security.txt',
				'finalUrl' => 'https://example.com/.well-known/security.txt',
				'redirects' => [],
			]);
		}, SecurityTxtCannotParseJsonException::class, "Cannot parse JSON: {$message}");
	}


	/**
	 * Either key reads, as either canonical spelling of a URL does: Base64 of a string JSON could write rebuilds the same bytes.
	 */
	public function testCreateFetchResultFromJsonValuesReadsBase64AsTheBytesItSpells(): void
	{
		foreach (["\xFF", "# Kontakt: Michal \xA9pa\xE8ek\n", 'Contact: mailto:security@example.com', ''] as $bytes) {
			$replayed = $this->securityTxtJson->createFetchResultFromJsonValues([
				'class' => SecurityTxtFetchResult::class,
				'formatVersion' => SecurityTxtJson::FORMAT_VERSION,
				'constructedUrl' => 'https://example.com/.well-known/security.txt',
				'finalUrl' => 'https://example.com/.well-known/security.txt',
				'redirects' => [],
				'contentsBase64' => base64_encode($bytes),
				'errors' => [],
				'warnings' => [],
			]);
			Assert::same($bytes, $replayed->getContents());
		}
	}


	/**
	 * The whole list comes back, every string decoded and the rest as it was, at any depth, because that is how it went.
	 */
	public function testCreateViolationsFromJsonValuesReadsParamsBase64(): void
	{
		$wellKnown = "# Kontakt: Michal \xA9pa\xE8ek\n";
		$violations = $this->securityTxtJson->createViolationsFromJsonValues([[
			'class' => SecurityTxtTopLevelDiffers::class,
			'paramsBase64' => [base64_encode($wellKnown), base64_encode('top-level')],
		]]);
		Assert::type(SecurityTxtTopLevelDiffers::class, $violations[0]);
		assert($violations[0] instanceof SecurityTxtTopLevelDiffers);
		Assert::same($wellKnown, $violations[0]->getWellKnownContents());
		Assert::same('top-level', $violations[0]->getTopLevelContents());

		$mismatch = $this->securityTxtJson->createViolationsFromJsonValues([[
			'class' => SecurityTxtCanonicalUriMismatch::class,
			'paramsBase64' => [base64_encode("https://example.com/\xFF"), [base64_encode('https://example.com/'), base64_encode('https://example.net/')]],
		]])[0];
		Assert::type(SecurityTxtCanonicalUriMismatch::class, $mismatch);
		// Re-serialized the same, so the strings reached the constructor decoded, at depth too
		Assert::same(
			['class' => SecurityTxtCanonicalUriMismatch::class, 'paramsBase64' => [base64_encode("https://example.com/\xFF"), [base64_encode('https://example.com/'), base64_encode('https://example.net/')]]],
			$mismatch->jsonSerialize(),
		);

		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtTopLevelDiffers::class, 'params' => ['a', 'b'], 'paramsBase64' => ['YQ==', 'Yg==']]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: params and paramsBase64 are both set');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtTopLevelDiffers::class, 'params' => null, 'paramsBase64' => ['YQ==', 'Yg==']]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: params and paramsBase64 are both set');
		Assert::throws(function () use ($wellKnown): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtTopLevelDiffers::class, 'paramsBase64' => [base64_encode($wellKnown), 'top-level']]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: paramsBase64 is not Base64 as this library writes it');
		Assert::throws(function (): void {
			$this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtTopLevelDiffers::class, 'paramsBase64' => 'YQ==']]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: params is missing or not an array');
	}


	public function testCreateFetcherExceptionFromJsonValuesReadsParamsBase64(): void
	{
		$exception = $this->securityTxtJson->createFetcherExceptionFromJsonValues([
			'error' => ['class' => SecurityTxtCannotParseHostnameException::class, 'paramsBase64' => [base64_encode("https://\xFF.example/")]],
		]);
		Assert::type(SecurityTxtCannotParseHostnameException::class, $exception);
		Assert::same(["https://\xFF.example/"], $exception->getMessageValues());
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues([
				'error' => ['class' => SecurityTxtCannotParseHostnameException::class, 'params' => ['a'], 'paramsBase64' => ['YQ==']],
			]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > params and paramsBase64 are both set');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues([
				'error' => ['class' => SecurityTxtCannotParseHostnameException::class, 'paramsBase64' => ['not Base64!']],
			]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > paramsBase64 is not Base64 as this library writes it');
	}


	/**
	 * An exception a violation carries is refused the way the one a result failed with is, but with its keys named as they are stored, without an `error` key around them.
	 */
	public function testCreateViolationsFromJsonValuesRefusesAnExceptionItCannotRebuild(): void
	{
		$exceptions = [
			'no class' => ['params' => []],
			'not an exception' => ['class' => DateInterval::class, 'params' => []],
			'no params' => ['class' => SecurityTxtCannotParseHostnameException::class],
			'both keys' => ['class' => SecurityTxtCannotParseHostnameException::class, 'params' => ['a'], 'paramsBase64' => ['YQ==']],
			'not Base64' => ['class' => SecurityTxtCannotParseHostnameException::class, 'paramsBase64' => ['not Base64!']],
		];
		$refused = [];
		foreach ($exceptions as $name => $exception) {
			$e = Assert::throws(function () use ($exception): void {
				$this->securityTxtJson->createViolationsFromJsonValues([['class' => SecurityTxtTopLevelPathOnly::class, 'params' => [null, $exception]]]);
			}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: Cannot create an object of class ' . SecurityTxtTopLevelPathOnly::class);
			$refused[$name] = $e?->getPrevious()?->getMessage();
		}
		Assert::same([
			'no class' => 'Cannot parse JSON: class is missing or not a string',
			'not an exception' => sprintf("Cannot parse JSON: class %s doesn't extend %s", DateInterval::class, SecurityTxtFetcherException::class),
			'no params' => 'Cannot parse JSON: params is missing or not an array',
			'both keys' => 'Cannot parse JSON: params and paramsBase64 are both set',
			'not Base64' => 'Cannot parse JSON: paramsBase64 is not Base64 as this library writes it',
		], $refused);
	}


	public function testCreateFetcherExceptionFromJsonValuesErrors(): void
	{
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues([]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => 'string']);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => []]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => 123]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > class is missing or not a string');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => 'foo bar']]);
		}, SecurityTxtCannotParseJsonException::class, "Cannot parse JSON: error > class foo bar doesn't exist");
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => DateTimeImmutable::class]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > params is missing or not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => DateTimeImmutable::class, 'params' => 'string']]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: error > params is missing or not an array');
		Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => DateInterval::class, 'params' => []]]); // If the constructor was called, it would generate a different message because we're passing it a wrong number of arguments
		}, SecurityTxtCannotParseJsonException::class, sprintf("Cannot parse JSON: error > class %s doesn't extend %s", DateInterval::class, SecurityTxtFetcherException::class));
		$e = Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => SecurityTxtNotFoundException::class, 'params' => [['https://example.com/' => []], 'https://example.com/']]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: Cannot create an object of class ' . SecurityTxtNotFoundException::class);
		Assert::type(SecurityTxtNotFoundWrongUrlStructureException::class, $e?->getPrevious());
		Assert::same('Cannot create Spaze\SecurityTxt\Fetcher\Exceptions\SecurityTxtNotFoundException: securityTxtUrls > https://example.com/ > ip is not set or not a string', $e?->getPrevious()?->getMessage());
		$e = Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => SecurityTxtCannotOpenUrlException::class, 'params' => ['https://example.com/', [], '192.0.2.1', 1337, null]]]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: Cannot create an object of class ' . SecurityTxtCannotOpenUrlException::class);
		Assert::type(ValueError::class, $e?->getPrevious());
		Assert::same('1337 is not a valid backing value for enum Spaze\SecurityTxt\Fetcher\SecurityTxtIpAddressType', $e?->getPrevious()?->getMessage());
		Assert::type(SecurityTxtUrlNotFoundException::class, $this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => ['class' => SecurityTxtUrlNotFoundException::class, 'params' => ['https://example.com/', 303, '1.1.1.0', SecurityTxtIpAddressType::V4->value]]]));
	}


	/**
	 * A host string the wire can carry but the decoder refuses takes the whole stored error down. A scheme WHATWG calls opaque runs no IDNA and its host is
	 * case sensitive, while a string is parsed back under HTTPS, which folds the case, so the name cannot rebuild the host it was written for. A check cannot reach such a
	 * host, it fetches over HTTP and HTTPS only, though a caller can build one directly the way this test does; a released 2.x writer stored the raw decode, so its blob for
	 * a label like `xn--khby` is refused the same way, a cache miss to check again, just like the result-level replay already refuses those. What this pins is the boundary
	 * refusing rather than degrading into a host that reads encoded, which was one host reading as two things.
	 */


	/**
	 * A URL is refused rather than rewritten, the way a host is. `HTTPS://EXAMPLE.com/x` parses, but into something else, so replaying it would hand back a URL nobody stored
	 * and a consumer would never see that it had changed. Either spelling this library writes is fine, since a result stored before URLs went on the wire as A-labels holds
	 * the readable one.
	 */
	public function testCreateFetcherExceptionFromJsonValuesRefusesAUrlItWouldRewrite(): void
	{
		foreach (["https://h\u{E1}\u{10D}ky.example/x", 'https://xn--hky-ela4t.example/x'] as $spelling) {
			$replayed = $this->securityTxtJson->createFetcherExceptionFromJsonValues([
				'error' => ['class' => SecurityTxtNoLocationHeaderException::class, 'params' => [$spelling, 302]],
			]);
			Assert::contains("h\u{E1}\u{10D}ky.example", $replayed->getMessage(), "a result holding {$spelling} does not replay readably");
		}
		$e = Assert::throws(function (): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues([
				'error' => ['class' => SecurityTxtNoLocationHeaderException::class, 'params' => ['HTTPS://EXAMPLE.com/x', 302]],
			]);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: Cannot create an object of class ' . SecurityTxtNoLocationHeaderException::class);
		Assert::type(ValueError::class, $e?->getPrevious());
	}


	/**
	 * @return array<string, array{0:string}>
	 */
	public function getHostSpellings(): array
	{
		return [
			'readable' => ["https://h\u{E1}\u{10D}ky.example/"],
			'the same host in punycode' => ['https://xn--hky-ela4t.example/'],
			'japanese' => ["https://\u{4F8B}\u{3048}.jp/"],
			'a label that does not decode reversibly' => ['https://xn--khby.example/'],
			'one that decodes out of normalization order' => ['https://xn--wuao.example/'],
			'mixed' => ['https://xn--bcher-kva.xn--khby.example/'],
			'plain' => ['https://EXAMPLE.com/'],
			'an IPv4 literal' => ['https://1.1.1.1/'],
			'an IPv6 literal' => ['https://[::1]/'],
		];
	}


	/**
	 * A host reaches storage as the name it reads as and has to come back as the same host. This is the inverse `SecurityTxtHost` used to carry itself, asserted here now
	 * that the reading back lives on the decoder, and over every spelling rather than the one the wire contract happens to sample.
	 *
	 * @dataProvider getHostSpellings
	 */
	public function testAStoredHostRebuildsTheHostItNames(string $url): void
	{
		$host = new SecurityTxtHost(new Url($url));
		$stored = new SecurityTxtHostNotFoundException(new Url('https://example.com/'), $host);
		$decoded = json_decode((string)json_encode(['error' => $stored]), true);
		assert(is_array($decoded));
		$replayed = $this->securityTxtJson->createFetcherExceptionFromJsonValues($decoded);
		Assert::same($stored->getMessage(), $replayed->getMessage());
		// The message only shows what a host reads as; a host is also the name the network is reached by, and both have to survive
		$rebuilt = $replayed->getMessageValues()[1];
		Assert::type(SecurityTxtHost::class, $rebuilt);
		assert($rebuilt instanceof SecurityTxtHost);
		Assert::same($host->getUnicode(), $rebuilt->getUnicode());
		Assert::same($host->getAscii(), $rebuilt->getAscii());
	}


	/**
	 * @return array<string, array{0:string}>
	 */
	public function getHostsTheWireCannotCarry(): array
	{
		return [
			'would read back as the IP address 0.0.3.40' => ['808'],
			'a valid spelling, but not one getUnicode() writes' => ['xn--bcher-kva.example'],
			'would read back lowercased' => ['Example.COM'],
			'a URL, not a host' => ['https://example.com/'],
			'not a hostname at all' => ['not a hostname'],
		];
	}


	/**
	 * A stored host is refused rather than rewritten, so whatever is accepted replays as the host it names. Each of these parses into something, which is why refusing is the
	 * point: accepted, they would rebuild a host nobody stored and the result would say so with nothing noticing.
	 *
	 * @dataProvider getHostsTheWireCannotCarry
	 */
	public function testAStoredHostThatWouldBeRewrittenIsRefused(string $host): void
	{
		$e = Assert::throws(function () use ($host): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues([
				'error' => ['class' => SecurityTxtHostNotFoundException::class, 'params' => ['https://example.com/', $host]],
			]);
		}, SecurityTxtCannotParseJsonException::class);
		Assert::type(SecurityTxtCannotParseHostnameException::class, $e?->getPrevious());
	}


	public function testCreateFetcherExceptionFromJsonValuesRefusesAHostItCannotRebuild(): void
	{
		$host = new SecurityTxtHost(new Url('foo://Plain.Example/x'));
		$live = new SecurityTxtHostNotFoundException(new Url('https://example.com/'), $host);
		Assert::contains($host->getUnicode(), $live->getMessage());
		$encoded = json_encode(['error' => $live]);
		assert(is_string($encoded));
		$decoded = json_decode($encoded, true);
		assert(is_array($decoded));
		$e = Assert::throws(function () use ($decoded): void {
			$this->securityTxtJson->createFetcherExceptionFromJsonValues($decoded);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: Cannot create an object of class ' . SecurityTxtHostNotFoundException::class);
		Assert::type(SecurityTxtCannotParseHostnameException::class, $e?->getPrevious());
	}


	/**
	 * The spread reads a string key as a named argument and ignores what an integer key says, feeding those values in iteration order, so the rebuild has to read keys the same
	 * two ways: `['3' => …, '0' => …]` means third-in-iteration-order-first, not fourth-parameter-and-first. The library writes params as a plain array, so only a blob written
	 * by someone else can carry keys like these, and it replays the same as it did when the constructors took the scalars themselves.
	 */
	public function testCreateFetcherExceptionFromJsonValuesReadsKeysLikeTheSpread(): void
	{
		$named = $this->securityTxtJson->createFetcherExceptionFromJsonValues([
			'error' => [
				'class' => SecurityTxtHostNotFoundException::class,
				'params' => ['host' => "h\u{E1}\u{10D}ky.example", 'url' => 'https://example.com/'],
			],
		]);
		Assert::same("Can't open https://example.com/, can't resolve h\u{E1}\u{10D}ky.example", $named->getMessage());
		// The host arrived as a string and reads as itself, so it was rebuilt into a host, not left in the string arm
		Assert::type(SecurityTxtHost::class, $named->getMessageValues()[1]);

		$decoded = json_decode('{"error": {"class": "' . str_replace('\\', '\\\\', SecurityTxtHostIpAddressInvalidException::class) . '", "params": {"0": "example.com", "1": "1.2.3.4", "3": 2, "2": "https://example.com/"}}}', true);
		assert(is_array($decoded));
		$outOfOrder = $this->securityTxtJson->createFetcherExceptionFromJsonValues($decoded);
		Assert::type(SecurityTxtHostIpAddressInvalidException::class, $outOfOrder);
		assert($outOfOrder instanceof SecurityTxtHostIpAddressInvalidException);
		Assert::same('Host example.com resolves to an invalid IPv6 address 1.2.3.4', $outOfOrder->getMessage());
		Assert::same(SecurityTxtIpAddressType::V6, $outOfOrder->getIpAddressType());
	}


	/**
	 * `createConstructorArguments()` rebuilds exactly two kinds of typed value, a host and a backed enum, so a constructor param of any other class type would serialize fine,
	 * work on every live check and fail only at replay in a consumer, taking each stored result carrying it along. Every concrete exception is enumerated from the filesystem,
	 * the way `getViolations()` nets violations, so a class added later is covered by being written. `Throwable` is allowed because `$previous` stays out of the params by
	 * convention, and a union is refused outright, which is the point of the change these boundaries came from.
	 */
	public function testEveryFetcherExceptionConstructorParamCanComeBackFromTheWire(): void
	{
		$files = glob(__DIR__ . '/../../src/Fetcher/Exceptions/*.php');
		assert(is_array($files));
		$namespace = (new ReflectionClass(SecurityTxtFetcherException::class))->getNamespaceName();
		$checked = 0;
		foreach ($files as $file) {
			$class = $namespace . '\\' . basename($file, '.php');
			assert(class_exists($class));
			$reflection = new ReflectionClass($class);
			if ($reflection->isAbstract() || !$reflection->isSubclassOf(SecurityTxtFetcherException::class)) {
				continue;
			}
			foreach ($reflection->getConstructor()?->getParameters() ?? [] as $parameter) {
				$type = $parameter->getType();
				Assert::true($type instanceof ReflectionNamedType, "{$class} \${$parameter->getName()} has a union type or no type at all");
				assert($type instanceof ReflectionNamedType);
				$name = $type->getName();
				// The types `json_decode()` produces, plus the ones the boundary rebuilds from one of them
				$replayable = in_array($name, ['string', 'int', 'float', 'bool', 'null', 'array', SecurityTxtHost::class, SecurityTxtRedirects::class, Url::class], true) || is_subclass_of($name, BackedEnum::class);
				// `$previous` is passed by a live caller and never serialized, so it is the one parameter whose type the wire never has to carry
				Assert::true(
					$replayable || ($name === Throwable::class && $parameter->getName() === 'previous'),
					"{$class} \${$parameter->getName()} is a {$name}, which a replay of stored JSON cannot rebuild",
				);
				$checked++;
			}
		}
		Assert::true($checked > 0); // Would pass without testing anything if the path above was wrong
	}


	/**
	 * The nullable type stays out of the rebuild: null is neither a case value nor a host name, so it passes through to the parameter that allows it.
	 */
	public function testCreateFetcherExceptionFromJsonValuesPassesNullThrough(): void
	{
		$replayed = $this->securityTxtJson->createFetcherExceptionFromJsonValues([
			'error' => [
				'class' => SecurityTxtCannotOpenUrlException::class,
				'params' => ['https://example.com/', [], null, null, null],
			],
		]);
		Assert::type(SecurityTxtCannotOpenUrlException::class, $replayed);
		assert($replayed instanceof SecurityTxtCannotOpenUrlException);
		Assert::null($replayed->getIpAddressType());
		Assert::null($replayed->getIpAddress());
		Assert::same("Can't open https://example.com/", $replayed->getMessage());
	}


	public function testCreateSecurityTxtFromJsonValues(): void
	{
		Assert::equal(new SecurityTxt(SecurityTxtValidationLevel::AllowInvalidValuesSilently), $this->securityTxtJson->createSecurityTxtFromJsonValues([]));

		$values = [
			'fileLocation' => null,
			'fields' => [
				['Preferred-Languages' => ['languages' => ['cs', 'en']]],
				['Canonical' => ['uri' => 'https://example.com/.well-known/security.txt']],
				['Contact' => ['uri' => 'https://example.com/contact']],
				['Acknowledgments' => ['uri' => 'https://example.com/acknowledgments']],
				['Hiring' => ['uri' => 'https://example.com/hiring']],
				['Policy' => ['uri' => 'https://example.com/policy']],
				['Encryption' => ['uri' => 'https://example.com/encryption']],
				['CSAF' => ['uri' => 'https://example.com/csaf']],
				['Bug-Bounty' => ['rewards' => true]],
			],
			'signatureVerifyResult' => [
				'dateTime' => '2025-09-23T17:02:54+02:00',
				'keyFingerprint' => '4BCAFED00D5CAFEBABE5DEADBEEF1234',
			],
		];
		$securityTxt = $this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		Assert::null($securityTxt->getFileLocation());
		Assert::null($securityTxt->getExpires());
		Assert::same('2025-09-23T17:02:54+02:00', $securityTxt->getSignatureVerifyResult()?->getDate()->format(DATE_RFC3339));
		Assert::same('4BCAFED00D5CAFEBABE5DEADBEEF1234', $securityTxt->getSignatureVerifyResult()?->getKeyFingerprint());
		Assert::same(['cs', 'en'], $securityTxt->getPreferredLanguages()?->getLanguages());
		Assert::same('https://example.com/.well-known/security.txt', $securityTxt->getCanonical()[0]->getUri());
		Assert::same('https://example.com/contact', $securityTxt->getContact()[0]->getUri());
		Assert::same('https://example.com/acknowledgments', $securityTxt->getAcknowledgments()[0]->getUri());
		Assert::same('https://example.com/hiring', $securityTxt->getHiring()[0]->getUri());
		Assert::same('https://example.com/policy', $securityTxt->getPolicy()[0]->getUri());
		Assert::same('https://example.com/encryption', $securityTxt->getEncryption()[0]->getUri());
		Assert::same('https://example.com/csaf', $securityTxt->getCsaf()[0]->getUri());
		Assert::true($securityTxt->getBugBounty()?->rewards());

		$values['fileLocation'] = 'https://foo/bar';
		$securityTxt = $this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		Assert::same('https://foo/bar', $securityTxt->getFileLocation());

		$values['fileLocation'] = 'foo';
		$securityTxt = $this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		Assert::same('foo', $securityTxt->getFileLocation());
	}


	public function testCreateSecurityTxtFromJsonValuesIncorrectValuesNoWarnings(): void
	{
		$days = 2600;
		$dateTime = (new DateTimeImmutable())->add(new DateInterval('P' . $days . 'D'))->format(DATE_RFC3339);
		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Expires' => [
						'dateTime' => $dateTime,
						'isExpired' => true,
						'inDays' => $days,
					],
				],
			],
			'signatureVerifyResult' => null,
		];
		$securityTxt = $this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		Assert::same($dateTime, $securityTxt->getExpires()?->getDateTime()->format(DATE_RFC3339));
	}


	public function testCreateSecurityTxtFromJsonValuesEmptyRequiredOnly(): void
	{
		$values = [
			'fileLocation' => null,
			'signatureVerifyResult' => null,
		];
		Assert::noError(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		});

		$values = [
			'fileLocation' => null,
			'fields' => null,
			'signatureVerifyResult' => null,
		];
		Assert::noError(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		});

		$values = [
			'fileLocation' => null,
			'fields' => [],
			'signatureVerifyResult' => null,
		];
		$securityTxt = $this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		Assert::null($securityTxt->getFileLocation());
		Assert::null($securityTxt->getExpires());
		Assert::null($securityTxt->getPreferredLanguages());
		Assert::same([], $securityTxt->getCanonical());
		Assert::same([], $securityTxt->getContact());
		Assert::same([], $securityTxt->getAcknowledgments());
		Assert::same([], $securityTxt->getHiring());
		Assert::same([], $securityTxt->getPolicy());
		Assert::same([], $securityTxt->getEncryption());
		Assert::same([], $securityTxt->getCsaf());
	}


	public function testCreateSecurityTxtFromJsonValuesInvalidJsonFields(): void
	{
		$values = [
			'fileLocation' => 42,
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fileLocation is not a string');

		$values = [
			'fileLocation' => null,
			'fields' => 'foo',
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields is not an array');

		$values = [
			'fileLocation' => null,
			'fields' => [
				'foo',
				'bar',
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields is not an array of arrays');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Bug-Bounty' => null,
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Bug-Bounty is not an array');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Bug-Bounty' => [],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Bug-Bounty > rewards is missing or not a bool');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Canonical' => null,
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Canonical is not an array');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Canonical' => [],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Canonical > uri is missing or not a string');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Expires' => null,
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Expires is not an array');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Expires' => [],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Expires > dateTime is missing or not a string');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Expires' => [
						'dateTime' => '2025-09-23T17:02:54+02:00',
					],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Expires > isExpired is missing or not a bool');


		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Expires' => [
						'dateTime' => '2025-09-23T17:02:54+02:00',
						'isExpired' => true,
					],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Expires > inDays is missing or not an int');


		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Expires' => [
						'dateTime' => 'foo',
						'isExpired' => true,
						'inDays' => 5,
					],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Expires > dateTime is wrong format');
		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Preferred-Languages' => null,
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Preferred-Languages is not an array');


		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Preferred-Languages' => [],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Preferred-Languages > languages is missing or not an array');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Preferred-Languages' => [
						'languages' => ['1', 2],
					],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > Preferred-Languages > languages contains an item which is not a string');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'Preferred-Languages' => [
						'languages' => ['cs', 'en'],
					],
				],
				[
					'Canonical' => [],
					'Preferred-Languages' => [],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > 1 must be a single-entry map');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					13 => 37,
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: field name is not a string');

		$values = [
			'fileLocation' => null,
			'fields' => [
				[
					'foo' => [],
				],
			],
			'signatureVerifyResult' => null,
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: fields > foo is an unsupported field');
	}


	public function testCreateSecurityTxtFromJsonValuesInvalidSignatureVerifyResult(): void
	{
		$values = [
			'signatureVerifyResult' => 'foo',
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: signatureVerifyResult is not an array');

		$values = [
			'signatureVerifyResult' => [],
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: signatureVerifyResult > keyFingerprint is missing or not a string');

		$values = [
			'signatureVerifyResult' => [
				'keyFingerprint' => '1234',
			],
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: signatureVerifyResult > dateTime is missing or not a string');

		$values = [
			'signatureVerifyResult' => [
				'keyFingerprint' => '1234',
				'dateTime' => 'foo',
			],
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createSecurityTxtFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: signatureVerifyResult > dateTime is wrong format');
	}


	/**
	 * Not every URL this library records has a spelling that reads back: a redirect to `ftp://%78n--a.example/` resolves, and the fetcher writes down where it led, but the
	 * `ftp://xn--a.example/` it serializes as will not parse in any spelling. A chain that refused one would take down the whole stored result it is only a part of.
	 */
	public function testAChainKeepsARedirectThatDoesNotReadBack(): void
	{
		$refused = 'ftp://xn--a.example/';
		Assert::null(Url::parse($refused));
		$built = new SecurityTxtUrlUnsupportedSchemeException(new Url('https://start.example/'), new SecurityTxtRedirects('https://start.example/.well-known/security.txt', $refused));
		$replayed = $this->securityTxtJson->createFetcherExceptionFromJsonValues(['error' => json_decode((string)json_encode($built), true)]);
		Assert::same($built->getMessage(), $replayed->getMessage());
		Assert::contains($refused, $replayed->getMessage());
		Assert::same(['https://start.example/.well-known/security.txt', $refused], $replayed->getRedirects()->toStrings());
	}


	public function testCreateRedirectsFromJsonValues(): void
	{
		$values = [
			'https://example.com/' => [
				'https://example.net/',
				'https://com.example/',
			],
			'https://example.org/' => [
				'https://net.example/',
				'https://com.example/',
			],
		];
		Assert::same($values, array_map(fn(SecurityTxtRedirects $r): array => $r->toStrings(), $this->securityTxtJson->createRedirectsFromJsonValues($values)));
	}


	public function testCreateRedirectsFromJsonValuesInvalidJson(): void
	{
		$values = [
			123 => [],
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createRedirectsFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: redirects key is of type int, not a string');

		$values = [
			'https://example.com/' => 'foo',
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createRedirectsFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: redirects > https://example.com/ is not an array');

		$values = [
			'https://example.com/' => [
				'https://example.net/',
				909,
			],
		];
		Assert::throws(function () use ($values): void {
			$this->securityTxtJson->createRedirectsFromJsonValues($values);
		}, SecurityTxtCannotParseJsonException::class, 'Cannot parse JSON: redirects contains an item which is not a string');
	}

}

(new SecurityTxtJsonTest())->run();
