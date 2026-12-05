import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import validate_profile as vp  # noqa: E402


class ValidatorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def write(self, name: str, content: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path


class SvgTests(ValidatorTestCase):
    def svg(self, body: str) -> Path:
        return self.write(
            "asset.svg",
            f'<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32">{body}</svg>',
        )

    def test_valid_svg_with_internal_gradient(self) -> None:
        path = self.svg(
            '<defs><linearGradient id="g"/></defs>'
            '<rect width="32" height="32" fill="url(#g)"/>'
        )
        self.assertEqual(vp.validate_svg_file(path, self.root), [])

    def test_script_is_rejected(self) -> None:
        path = self.svg("<script>alert(1)</script>")
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("script" in error for error in errors))

    def test_event_handler_is_rejected(self) -> None:
        path = self.svg('<rect width="1" height="1" onclick="alert(1)"/>')
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("event handler" in error for error in errors))

    def test_external_href_is_rejected(self) -> None:
        path = self.svg('<image href="https://example.com/x.png"/>')
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("external reference" in error for error in errors))

    def test_protocol_relative_href_is_rejected(self) -> None:
        path = self.svg('<image href="' + "/" + '/example.com/x.png"/>')
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("external reference" in error for error in errors))

    def test_internal_href_is_allowed(self) -> None:
        path = self.svg('<circle id="dot"/><use href="#dot"/>')
        self.assertEqual(vp.validate_svg_file(path, self.root), [])

    def test_pinned_shields_logos_are_allowed(self) -> None:
        for badge in ("github", "telegram", "chrome-store"):
            name = f"assets/community/{badge}.svg"
            with self.subTest(badge=badge):
                path = self.write(name, (vp.ROOT / name).read_text(encoding="utf-8"))
                self.assertEqual(vp.validate_svg_file(path, self.root), [])

    def test_pinned_logo_cannot_be_reused_in_another_svg(self) -> None:
        name = "assets/community/github.svg"
        path = self.write("assets/community/other.svg", (vp.ROOT / name).read_text(encoding="utf-8"))
        self.assertTrue(any("unapproved embedded SVG logo" in e for e in vp.validate_svg_file(path, self.root)))

    def test_wrong_logo_in_contact_badge_is_rejected(self) -> None:
        name = "assets/community/telegram.svg"
        path = self.write(name, (vp.ROOT / "assets/community/github.svg").read_text(encoding="utf-8"))
        self.assertTrue(any("unapproved embedded SVG logo" in e for e in vp.validate_svg_file(path, self.root)))

    def test_malformed_logo_data_is_rejected(self) -> None:
        path = self.write(
            "assets/community/github.svg",
            '<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/svg+xml;base64,%"/></svg>',
        )
        self.assertTrue(any("unapproved embedded SVG logo" in e for e in vp.validate_svg_file(path, self.root)))

    def test_style_import_is_rejected(self) -> None:
        path = self.svg('<style>@import url(https://example.com/x.css);</style>')
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("@import" in error for error in errors))

    def test_external_paint_url_is_rejected(self) -> None:
        path = self.svg('<rect width="1" height="1" fill="url(https://example.com/x.svg)"/>')
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("paint/reference" in error for error in errors))

    def test_invalid_xml_is_rejected(self) -> None:
        path = self.write("broken.svg", "<svg><path></svg>")
        errors = vp.validate_svg_file(path, self.root)
        self.assertTrue(any("invalid XML" in error for error in errors))


class ReferenceTests(ValidatorTestCase):
    def test_allowed_repo(self) -> None:
        url = "https://github.com/achupurygin-cpu/achupurygin-cpu"
        self.assertEqual(vp.validate_reference(url, "test", self.root), [])

    def test_unapproved_own_repo(self) -> None:
        url = "https://github.com/achupurygin-cpu/" + "example-private-repo"
        errors = vp.validate_reference(url, "test", self.root)
        self.assertTrue(any("not approved" in error for error in errors))

    def test_protocol_relative_allowed_repo(self) -> None:
        url = "/" + "/github.com/achupurygin-cpu/achupurygin-cpu"
        self.assertEqual(vp.validate_reference(url, "test", self.root), [])

    def test_protocol_relative_unknown_host(self) -> None:
        url = "//" + "evil.example/x"
        errors = vp.validate_reference(url, "test", self.root)
        self.assertTrue(any("not approved" in error for error in errors))

    def test_local_reference(self) -> None:
        self.write("assets/file.txt", "ok")
        self.assertEqual(vp.validate_reference("assets/file.txt", "test", self.root), [])
        errors = vp.validate_reference("assets/missing.txt", "test", self.root)
        self.assertTrue(any("missing" in error for error in errors))

    def test_anchor_and_unsupported_scheme(self) -> None:
        self.assertEqual(vp.validate_reference("#section", "test", self.root), [])
        url = "mailto:user" + "@" + "example.com"
        errors = vp.validate_reference(url, "test", self.root)
        self.assertTrue(any("unsupported" in error for error in errors))


class TextTests(ValidatorTestCase):
    def test_secret_is_rejected(self) -> None:
        token = "ghp_" + "a" * 36
        path = self.write("notes.txt", f"token: {token}\n")
        errors = vp.scan_text_file(path, self.root)
        self.assertTrue(any("GitHub personal access token" in error for error in errors))

    def test_unapproved_repo_link_is_rejected(self) -> None:
        url = "github.com/achupurygin-cpu/" + "example-private-repo"
        path = self.write("notes.txt", url)
        errors = vp.scan_text_file(path, self.root)
        self.assertTrue(any("not approved" in error for error in errors))

    def test_allowed_repo_link_passes(self) -> None:
        path = self.write(
            "notes.txt",
            "https://github.com/achupurygin-cpu/achupurygin-cpu",
        )
        self.assertEqual(vp.scan_text_file(path, self.root), [])

    def test_protocol_relative_url_is_rejected(self) -> None:
        url = "/" + "/example.com/x"
        path = self.write("notes.txt", url)
        errors = vp.scan_text_file(path, self.root)
        self.assertTrue(any("protocol-relative" in error for error in errors))

    def test_email_is_rejected(self) -> None:
        email = "user" + "@" + "example.com"
        path = self.write("notes.txt", email)
        errors = vp.scan_text_file(path, self.root)
        self.assertTrue(any("email" in error for error in errors))


class ReadmeTests(ValidatorTestCase):
    def make_readme(self, body: str) -> Path:
        return self.write(
            "README.md",
            "# Test\n\n"
            f"{body}\n\n"
            "## About Me\n\n"
            "## Featured Projects\n\n"
            "## Tech Stack\n",
        )

    def test_valid_readme(self) -> None:
        self.write("assets/shot.png", "not-a-real-image")
        readme = self.make_readme(
            "![shot](assets/shot.png)\n\n"
            "[GitHub](https://github.com/achupurygin-cpu)"
        )
        self.assertEqual(vp.validate_readme(readme, self.root), [])

    def test_badge_link_checks_both_image_and_destination(self) -> None:
        self.write("assets/store.svg", "<svg/>")
        readme = self.make_readme(
            "[![Chrome Web Store](assets/store.svg)](https://chromewebstore.google.com/detail/example)"
        )
        self.assertEqual(vp.validate_readme(readme, self.root), [])
        readme = self.make_readme("[![Store](assets/store.svg)](https://example.com/store)")
        self.assertTrue(any("external host" in e for e in vp.validate_readme(readme, self.root)))
        readme = self.make_readme("[![Store](assets/missing.svg)](https://chromewebstore.google.com/detail/example)")
        self.assertTrue(any("missing" in e for e in vp.validate_readme(readme, self.root)))

    def test_badge_link_rejects_missing_relative_destination(self) -> None:
        self.write("assets/store.svg", "<svg/>")
        readme = self.make_readme("[![Store](assets/store.svg)](missing.md)")
        self.assertTrue(any("missing.md" in e for e in vp.validate_readme(readme, self.root)))

    def test_about_must_precede_projects_and_stack(self) -> None:
        readme = self.write("README.md", "## Featured Projects\n\n## About Me\n\n## Tech Stack\n")
        self.assertTrue(any("out of order" in e for e in vp.validate_readme(readme, self.root)))

    def test_missing_image_is_rejected(self) -> None:
        readme = self.make_readme("![shot](assets/missing.png)")
        errors = vp.validate_readme(readme, self.root)
        self.assertTrue(any("does not exist" in error for error in errors))

    def test_external_image_is_rejected(self) -> None:
        readme = self.make_readme("![shot](https://example.com/x.png)")
        errors = vp.validate_readme(readme, self.root)
        self.assertTrue(any("external image" in error for error in errors))

    def test_allowed_external_images_in_both_syntaxes(self) -> None:
        url = "https://readme-typing-svg.demolab.com/?size=17&lines=Hello"
        readme = self.make_readme(
            f'![Typing text]({url})\n\n<img alt="Typing text" src="{url.replace("&", "&amp;")}">'
        )
        self.assertEqual(vp.validate_readme(readme, self.root), [])

    def test_image_service_is_not_an_allowed_link(self) -> None:
        url = "https://readme-typing-svg.demolab.com/?lines=Hello"
        readme = self.make_readme(f"![Typing text]({url})\n\n[Same URL]({url})")
        self.assertTrue(any("external host" in e for e in vp.validate_readme(readme, self.root)))

    def test_image_source_rejects_alternate_transport_and_authority(self) -> None:
        host = "readme-typing-svg.demolab.com"
        for url in (
            f"http://{host}/", f"//{host}/", f"https://{host}/other",
            f"https://{host}:444/", f"https://{host}.example.org/",
            f"https://user:pass@{host}/", f"https://{host}/#section",
        ):
            with self.subTest(url=url):
                self.assertTrue(vp.validate_image(url, "Typing", "test", self.root))

    def test_external_image_requires_alt(self) -> None:
        readme = self.make_readme("![](https://readme-typing-svg.demolab.com/?lines=Hello)")
        self.assertTrue(any("alt text" in e for e in vp.validate_readme(readme, self.root)))

    def test_encoded_own_repo_in_image_url_is_rejected(self) -> None:
        url = (
            "https://readme-typing-svg.demolab.com/?lines="
            "https%3A%2F%2Fgithub.com%2Fachupurygin-cpu%2F" + "example-private-repo"
        )
        readme = self.make_readme(f"![Typing text]({url})")
        self.assertTrue(any("own repository" in e for e in vp.validate_readme(readme, self.root)))

    def test_unchecked_srcset_is_rejected(self) -> None:
        self.write("assets/icon.png", "not-a-real-image")
        readme = self.make_readme('<img alt="Icon" src="assets/icon.png" srcset="https://example.com/x.png 2x">')
        self.assertTrue(any("responsive image" in e for e in vp.validate_readme(readme, self.root)))

    def test_named_decorative_footer_has_empty_alt(self) -> None:
        for name in ("footer.svg", "footer-waving.svg"):
            with self.subTest(name=name):
                path = f"assets/community/{name}"
                self.write(path, "<svg/>")
                readme = self.make_readme(f'<img src="{path}" alt="" width="100%">')
                self.assertEqual(vp.validate_readme(readme, self.root), [])

    def test_content_image_without_alt_is_rejected(self) -> None:
        self.write("assets/shot.png", "not-a-real-image")
        readme = self.make_readme("![](assets/shot.png)")
        errors = vp.validate_readme(readme, self.root)
        self.assertTrue(any("alt text" in error for error in errors))

    def test_small_decorative_icon_with_empty_alt_is_allowed(self) -> None:
        self.write("assets/icon.png", "not-a-real-image")
        readme = self.make_readme(
            '<img src="assets/icon.png" width="20" height="20" alt="">'
        )
        self.assertEqual(vp.validate_readme(readme, self.root), [])

    def test_missing_alt_attribute_is_rejected(self) -> None:
        self.write("assets/shot.png", "not-a-real-image")
        readme = self.make_readme('<img src="assets/shot.png" width="100%">')
        errors = vp.validate_readme(readme, self.root)
        self.assertTrue(any("alt attribute" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
