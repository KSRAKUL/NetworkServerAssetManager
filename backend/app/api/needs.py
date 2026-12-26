"""Which sources each check needs. Used to say "no answer" instead of a wrong one."""
from ..services import inside
from ..services.rules import CLEANUP, COVERAGE

APART = ("R010", "R012", "R015", "R027", "R028", "R045", "R046")   # these do not look at the running machines
NEEDS = {"R010": ["applications"], "R012": ["applications", "people"], "R004": ["cmdb", "applications"], "R009": ["cmdb", "applications"], "R011": ["cmdb", "people"],
         "R015": ["decommissions"], "R025": ["cmdb"], "R027": ["cmdb"], "R028": [], "R031": ["ipam", "cmdb"], "R043": ["cmdb", "scan"], "R044": [], "R046": ["cmdb", "companies"], "R032": ["scan", "people"], "R034": ["scan", "accounts"], **{r: ["scan"] for r in (*inside.INSIDE, "R040", "R045") if r not in ("R032", "R034")},
         **{r: ["cmdb", s] for r, s in {**COVERAGE, **CLEANUP}.items()}}
