//go:build !linux

/*
 * @file uname_other.go
 * @brief Stand-in for uname on platforms the sensor does not run on.
 * @author Santiago Caicedo
 */

package hostinfo

import "errors"

// uname fails: the sensor only runs on Linux.
func uname() (machine, release string, err error) {
	return "", "", errors.New("the sensor only runs on Linux")
}
