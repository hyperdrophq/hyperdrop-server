package apibase

import "hyperdrop/core/accountrule"

// ValidUsername is the server's account-name rule, 3-32 of lowercase a-z,
// 0-9, dot, dash and underscore, checked client-side so a name the server
// would refuse fails before an install or a request is started. The rule
// is core/accountrule's.
func ValidUsername(name string) bool { return accountrule.ValidUsername(name) }
