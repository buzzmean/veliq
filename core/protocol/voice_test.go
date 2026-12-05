package protocol

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestVoiceCleanAndMicroLoss(t *testing.T) {
	var copies atomic.Int32
	lost := uint64(0)
	sent := uint64(0)
	var allowed atomic.Bool
	allowed.Store(true)
	stats := func() (uint64, uint64) { return lost, sent }
	voice := NewVoiceBurstSender(stats, allowed.Load, func(b []byte) error {
		_, _, dup, ok := ProtectedFrame(b)
		if ok && dup {
			copies.Add(1)
		}
		return nil
	})
	defer voice.Close()
	p := make([]byte, 160)
	for range 100 {
		sent++
		if hit, _ := voice.Try(1, p); hit {
			t.Fatal("Р»РёС€РЅРёР№ РєР°РґСЂ РЅР° С‡РёСЃС‚РѕРј РїСѓС‚Рё")
		}
	}
	if copies.Load() != 0 {
		t.Fatal("РєРѕРїРёРё РЅР° С‡РёСЃС‚РѕРј РїСѓС‚Рё")
	}
	now := time.Now()
	var v, g trigger
	v.sample(now, 0, 0, true)
	g.active(now, 0, 0)
	if !v.sample(now.Add(time.Second), 1, 20, true) || g.active(now.Add(time.Second), 1, 20) {
		t.Fatal("РїРѕСЂРѕРі РїРѕС‚РµСЂСЊ")
	}
	if v.sample(now.Add(11*time.Second), 1, 80, true) {
		t.Fatal("Р·Р°С‰РёС‚Р° РїРµСЂРµР¶РёР»Р° 10 СЃРµРєСѓРЅРґ")
	}
	lost++
	time.Sleep(55 * time.Millisecond)
	if hit, e := voice.Try(1, p); !hit || e != nil {
		t.Fatal(hit, e)
	}
	if hit, _ := voice.Try(1, make([]byte, 400)); hit {
		t.Fatal("СЃР»РёС€РєРѕРј Р±РѕР»СЊС€РѕР№ РїР°РєРµС‚")
	}
	allowed.Store(false)
	if hit, _ := voice.Try(1, p); hit {
		t.Fatal("РїРµСЂРµРіСЂСѓР¶РµРЅРЅС‹Р№ СЂРµР»РµР№")
	}
}
