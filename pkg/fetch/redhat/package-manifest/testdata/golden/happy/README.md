## Repository of Red Hat Package Manifest data accumulation

All the data in this repository are read from the following pages by Red Hat, Inc., each kept in origin/ at the path given.

- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html-single/package_manifest/index (origin/8/html-single/package_manifest/index.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/package_manifest/index (origin/9/html-single/package_manifest/index.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-appstream (origin/10/plan-appstream.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-baseos (origin/10/plan-baseos.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-crb (origin/10/plan-crb.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-extensions (origin/10/plan-extensions.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-high_availability (origin/10/plan-high_availability.html)
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-supplementary (origin/10/plan-supplementary.html)

docs.redhat.com refuses automated clients, so the pages are saved from a browser by hand, and origin/ keeps each as saved. The tables in raw/package/ and raw/module/ are read from them.

To update the tables, save each page above again from a browser, in a private window so that nothing of your account is saved with it ("Save Page As", HTML only), and put it over the one at its path in origin/. Put a page that is new at the path of its URL with ".html" added, such as a page RHEL 10 adds for a repository (https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-repositories lists them), and delete from origin/ a page Red Hat no longer publishes. Then run in this repository:

    vuls-data-update fetch redhat-package-manifest --dir .

It reads every page in origin/, and fails, writing nothing, on a page put at another path than its URL's, naming the path. Then commit origin/ with the tables it rebuilt, and push the repository where it is pulled from: a run elsewhere reads only the pages pushed.

### Copyright and License notice

Copyright © Red Hat, Inc.
The text of and illustrations in this document are licensed by Red Hat under a Creative Commons Attribution–Share Alike 3.0 Unported license ("CC-BY-SA"). An explanation of CC-BY-SA is available at http://creativecommons.org/licenses/by-sa/3.0/. In accordance with CC-BY-SA, if you distribute this document or an adaptation of it, you must provide the URL for the original version.
Red Hat, as the licensor of this document, waives the right to enforce, and agrees not to assert, Section 4d of CC-BY-SA to the fullest extent permitted by applicable law.

The pages in origin/ are the documents above, as saved from docs.redhat.com. Those of RHEL 8 and 9 carry their Legal Notice. For those of RHEL 10, see https://docs.redhat.com/en/legal-notice.
