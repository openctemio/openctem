package scope

import "testing"

func TestPatternOverlaps(t *testing.T) {
	for _, c := range []struct {
		a, b Pattern
		want bool
	}{
		{Pattern{"domain", "*.shop.example"}, Pattern{"domain", "pay.shop.example"}, true},
		{Pattern{"domain", "*.shop.example"}, Pattern{"domain", "shop.example"}, true},
		{Pattern{"domain", "**.pay.shop.example"}, Pattern{"domain", "*.shop.example"}, true},
		{Pattern{"domain", "Pay.Shop.Example"}, Pattern{"subdomain", "pay.shop.example"}, true},
		{Pattern{"domain", "pay.shop.example"}, Pattern{"domain", "shop.example"}, false},
		{Pattern{"domain", "*.shop.example"}, Pattern{"domain", "workshop.example"}, false},
		{Pattern{"url", "https://pay.shop.example:8443/api/*"}, Pattern{"domain", "*.shop.example"}, true},
		{Pattern{"url", "*://pay.shop.example/*"}, Pattern{"url", "http://pay.shop.example/a"}, true},
		{Pattern{"url", "https://other.example/*"}, Pattern{"domain", "*.shop.example"}, false},
		{Pattern{"url", "https://203.0.113.9/*"}, Pattern{"cidr", "203.0.113.0/24"}, true},
		{Pattern{"cidr", "203.0.113.0/28"}, Pattern{"ip_range", "203.0.113.10-203.0.113.40"}, true},
		{Pattern{"cidr", "203.0.113.0/28"}, Pattern{"ip_address", "203.0.113.20"}, false},
		{Pattern{"ip_address", "203.0.113.20"}, Pattern{"ip_address", "::ffff:203.0.113.20"}, true},
		{Pattern{"cidr", "2001:db8::/32"}, Pattern{"cidr", "0.0.0.0/0"}, false},
		{Pattern{"ip_address", "203.0.113.20"}, Pattern{"domain", "*.shop.example"}, false},
		{Pattern{"repository", "github.com/shop/*"}, Pattern{"repository", "github.com/shop/api"}, true},
		{Pattern{"repository", "github.com/shop/api"}, Pattern{"repository", "github.com/other/api"}, false},
		{Pattern{"repository", "github.com/shop/api"}, Pattern{"domain", "github.com"}, false},
	} {
		if got, back := c.a.Overlaps(c.b), c.b.Overlaps(c.a); got != c.want || back != c.want {
			t.Errorf("%v and %v = %v, %v; want %v", c.a, c.b, got, back, c.want)
		}
	}
}
