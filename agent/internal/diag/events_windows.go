//go:build windows

package diag

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
)

// QueryWindowsEvents reads recent Error/Critical events via wevtapi.dll (zero shell).
func (i *Inspector) QueryWindowsEvents(p QueryWindowsEventsParams) (*QueryWindowsEventsResult, error) {
	logName, minutes, maxEvents, err := normalizeEventParams(p)
	if err != nil {
		return nil, err
	}

	wevtapi := syscall.NewLazyDLL("wevtapi.dll")
	evtQuery := wevtapi.NewProc("EvtQuery")
	evtNext := wevtapi.NewProc("EvtNext")
	evtRender := wevtapi.NewProc("EvtRender")
	evtClose := wevtapi.NewProc("EvtClose")

	millis := int64(minutes) * 60 * 1000
	xpath := fmt.Sprintf("*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= %d]]]", millis)

	channelPtr, err := syscall.UTF16PtrFromString(logName)
	if err != nil {
		return nil, err
	}
	queryPtr, err := syscall.UTF16PtrFromString(xpath)
	if err != nil {
		return nil, err
	}

	hQuery, _, callErr := evtQuery.Call(
		0,
		uintptr(unsafe.Pointer(channelPtr)),
		uintptr(unsafe.Pointer(queryPtr)),
		uintptr(evtQueryChannelPath|evtQueryReverseDirection),
	)
	if hQuery == 0 {
		return nil, fmt.Errorf("EvtQuery failed for %s: %v", logName, callErr)
	}
	defer evtClose.Call(hQuery)

	events := []WindowsEventRecord{}
	handles := make([]uintptr, 16)

	for len(events) < maxEvents {
		batchSize := maxEvents - len(events)
		if batchSize > len(handles) {
			batchSize = len(handles)
		}
		var returned uint32
		r, _, _ := evtNext.Call(
			hQuery,
			uintptr(batchSize),
			uintptr(unsafe.Pointer(&handles[0])),
			uintptr(2000),
			0,
			uintptr(unsafe.Pointer(&returned)),
		)
		if r == 0 || returned == 0 {
			break
		}
		for idx := uint32(0); idx < returned; idx++ {
			xmlStr := renderEventXML(evtRender, handles[idx])
			evtClose.Call(handles[idx])
			level := "Error"
			if strings.Contains(xmlStr, "<Level>1</Level>") {
				level = "Critical"
			}
			events = append(events, WindowsEventRecord{
				LogName: logName,
				Level:   level,
				RawXML:  xmlStr,
			})
		}
	}

	return &QueryWindowsEventsResult{
		Supported:          true,
		Platform:           runtime.GOOS,
		LogName:            logName,
		QueryWindowMinutes: minutes,
		Events:             events,
	}, nil
}

func renderEventXML(evtRender *syscall.LazyProc, hEvent uintptr) string {
	var bufUsed, propCount uint32
	_, _, _ = evtRender.Call(0, hEvent, uintptr(evtRenderEventXML), 0, 0, uintptr(unsafe.Pointer(&bufUsed)), uintptr(unsafe.Pointer(&propCount)))
	if bufUsed == 0 {
		return ""
	}
	if bufUsed > 65536 {
		bufUsed = 65536
	}
	buf := make([]uint16, bufUsed/2+1)
	r, _, _ := evtRender.Call(
		0,
		hEvent,
		uintptr(evtRenderEventXML),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufUsed)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}
