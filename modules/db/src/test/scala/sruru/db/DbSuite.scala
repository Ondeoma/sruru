package sruru.db

/**
 * DB を使うテストの土台（sbirds-lib の testkit）. TEST_DATABASE_URL がなければ、DB を使うテスト（withDb）は飛ばす
 * （例: jdbc:postgresql://localhost:54360/sruru_test. 利用者・パスワードは TEST_DATABASE_USER・TEST_DATABASE_PASSWORD）.
 */
abstract class DbSuite extends sbirds.testkit.DbSuite("sruru")
