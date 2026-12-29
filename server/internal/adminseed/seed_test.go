package adminseed

import (
	"strings"
	"testing"
)

func TestPrepareUsersRejectsMustChangePasswordFalse(t *testing.T) {
	raw := []byte(`{"users":[{"username":"owner","email":"owner@example.test","role":"owner","password":"correct horse battery staple","must_change_password":false}]}`)
	_, err := PrepareUsers(raw, testValidators())
	if err == nil || !strings.Contains(err.Error(), "must_change_password") {
		t.Fatalf("err=%v want must_change_password rejection", err)
	}
}

func TestPrepareUsersRejectsDuplicateNormalizedUsername(t *testing.T) {
	raw := []byte(`{"users":[
{"username":"Owner","email":"a@example.test","role":"owner","password":"correct horse battery staple"},
{"username":"owner","email":"b@example.test","role":"viewer","password":"correct horse battery staple"}
]}`)
	_, err := PrepareUsers(raw, testValidators())
	if err == nil || !strings.Contains(err.Error(), "duplicates another seed user") {
		t.Fatalf("err=%v want duplicate rejection", err)
	}
}

func TestPrepareUsersGeneratesMissingAndPublishedPasswords(t *testing.T) {
	raw := []byte(`{"users":[
{"username":"a","role":"owner"},
{"username":"b","role":"owner","password":"` + PublishedPassword + `"},
{"username":"c","role":"owner","password":"correct horse battery staple"}
]}`)
	users, err := PrepareUsers(raw, testValidators())
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range users[:2] {
		if !user.PasswordGenerated || len(user.Password) != 32 || !user.MustChangePassword {
			t.Fatalf("%s: generated=%v length=%d must_change=%v", user.Username, user.PasswordGenerated, len(user.Password), user.MustChangePassword)
		}
	}
	if users[0].Password == users[1].Password {
		t.Fatal("two users got the same password")
	}
	if users[2].PasswordGenerated || users[2].Password != "correct horse battery staple" {
		t.Fatalf("the password of the seed was replaced: %+v", users[2])
	}
}

func testValidators() Validators {
	return Validators{
		NormalizeUsername: func(raw string) (string, string, error) {
			value := strings.TrimSpace(raw)
			return value, strings.ToLower(value), nil
		},
		NormalizeEmail: func(raw string) (string, string, error) {
			value := strings.TrimSpace(raw)
			return value, strings.ToLower(value), nil
		},
		ValidatePassword: func(string) error {
			return nil
		},
	}
}
