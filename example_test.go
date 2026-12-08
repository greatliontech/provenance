package provenance_test

import (
	"context"
	"fmt"
	"log"

	"github.com/greatliontech/provenance"
)

const (
	exampleSSHPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPP6WlAoH9SE9yHjia5AdAfaOvtraHpuzsbIIgfwrDdL example@example.invalid\n"
	exampleSSHCommit = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Example Author <author@example.invalid> 1790164800 +0000\n" +
		"committer Example Author <author@example.invalid> 1790164800 +0000\n" +
		"gpgsig -----BEGIN SSH SIGNATURE-----\n" +
		" U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg8/paUCgf1IT3IeOJrkB0\n" +
		" B9o6+2toem7OxsgiB/CsN0sAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3Nz\n" +
		" aC1lZDI1NTE5AAAAQK4WZHdOjF+18gr+Bv1VNbHiz2NXtJojopY9troM+CPPoJCj\n" +
		" uIB1YbvCkEk/ZPKDWmtwBqKyTM+hGOsgBbBS+wM=\n" +
		" -----END SSH SIGNATURE-----\n" +
		"\n" +
		"example signed commit\n"
)

func ExampleParsePinnedKey() {
	key, err := provenance.ParsePinnedKey(provenance.SSH, exampleSSHPubKey)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(key.Kind(), key.Fingerprint())
	// Output:
	// ssh SHA256:mhIaFdZlv36zODj8hsp5LebLUfl2Ue2OXuZJDBAjvH4
}

func ExampleVerifyPinned() {
	key, err := provenance.ParsePinnedKey(provenance.SSH, exampleSSHPubKey)
	if err != nil {
		log.Fatal(err)
	}
	obj := provenance.Object{
		Kind:   provenance.Commit,
		Format: provenance.SHA1,
		Raw:    []byte(exampleSSHCommit),
	}
	verified, err := provenance.VerifyPinned(obj, []provenance.PinnedKey{key})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verified.Kind, verified.Fingerprint == key.Fingerprint())
	// Output:
	// ssh true
}

func ExampleVerifyObject() {
	key, err := provenance.ParsePinnedKey(provenance.SSH, exampleSSHPubKey)
	if err != nil {
		log.Fatal(err)
	}
	policy := provenance.Policy{
		Keys: []provenance.PinnedKey{key},
	}
	if err := policy.Validate(); err != nil {
		log.Fatal(err)
	}
	obj := provenance.Object{
		Kind:   provenance.Commit,
		Format: provenance.SHA1,
		Raw:    []byte(exampleSSHCommit),
	}
	res, err := provenance.VerifyObject(context.Background(), obj, policy)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.Key.Kind, res.Identity == nil)
	// Output:
	// ssh true
}
